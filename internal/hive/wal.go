package hive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/ProximaCA/artex-copatelonline/internal/bandit"
)

const (
	walFileName         = "swarm_board.wal"
	walBatchWindow      = 500 * time.Microsecond
	walBatchMaxOps      = 64
	walCompactThreshold = 512
	walMaxFileBytes     = 64 << 20
)

// TaskClaimConflictError wraps ErrTaskAlreadyClaimed with the current owner and a suggested next unclaimed task ID.
type TaskClaimConflictError struct {
	TaskID       string
	OwnerAgentID string
	NextTaskID   string
}

// Error formats the claim conflict with actionable guidance for the caller.
func (e *TaskClaimConflictError) Error() string {
	if e == nil {
		return ErrTaskAlreadyClaimed.Error()
	}
	if e.NextTaskID != "" {
		return fmt.Sprintf("task %s is already claimed by %s; claim %s instead or omit task_id to auto-assign", e.TaskID, e.OwnerAgentID, e.NextTaskID)
	}
	return fmt.Sprintf("task %s is already claimed by %s", e.TaskID, e.OwnerAgentID)
}

// Unwrap allows errors.Is(err, ErrTaskAlreadyClaimed) to match TaskClaimConflictError.
func (e *TaskClaimConflictError) Unwrap() error {
	return ErrTaskAlreadyClaimed
}

// DeadEndProbe records a confirmed unproductive endpoint/method probe so resumed agents do not waste budget re-probing it.
type DeadEndProbe struct {
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method,omitempty"`
	Reason     string `json:"reason"`
	StatusCode int    `json:"status_code,omitempty"`
	ProbedAt   string `json:"probed_at,omitempty"`
}

// TaskResumeBody carries structured in-flight progress persisted inside a SwarmTask for seamless post-timeout handoff and resume.
type TaskResumeBody struct {
	Facts            []string         `json:"facts,omitempty"`
	Leads            []string         `json:"leads,omitempty"`
	DeadEnds         []DeadEndProbe   `json:"dead_ends,omitempty"`
	Scratchpad       []string         `json:"scratchpad,omitempty"`
	LastStep         string           `json:"last_step,omitempty"`
	LastEndpoint     string           `json:"last_endpoint,omitempty"`
	BanditSnapshot   *bandit.Snapshot `json:"bandit_snapshot,omitempty"`
	TimeoutCount     int              `json:"timeout_count,omitempty"`
	ResumedFromAgent string           `json:"resumed_from_agent,omitempty"`
	UpdatedAt        string           `json:"updated_at,omitempty"`
}

// SwarmTask represents a single claimable work item on a project's 3-column Kanban taskbar.
type SwarmTask struct {
	ID            string          `json:"id"`
	Title         string          `json:"title"`
	Description   string          `json:"description,omitempty"`
	Column        string          `json:"column"`   // todo | in_progress | done
	Priority      string          `json:"priority"` // P0 | P1 | P2 | P3
	Role          string          `json:"role"`     // scout | forager | alchemist | critic | guard
	OwnerAgentID  string          `json:"owner_agent_id,omitempty"`
	LinkedItemID  string          `json:"linked_item_id,omitempty"` // CHAIN-xxx | LEAD-xxx | BAR-xxx:role
	Blocked       bool            `json:"blocked,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	Resolution    string          `json:"resolution,omitempty"` // verified | ruled_out | completed
	TokensUsed    int             `json:"tokens_used,omitempty"`
	CostUSD       float64         `json:"cost_usd,omitempty"`
	DurationSec   float64         `json:"duration_sec,omitempty"`
	CreatedUTC    string          `json:"created_utc"`
	ClaimedUTC    string          `json:"claimed_utc,omitempty"`
	LeaseUntilUTC string          `json:"lease_until_utc,omitempty"`
	CompletedUTC  string          `json:"completed_utc,omitempty"`
	FenceEpoch    uint64          `json:"fence_epoch,omitempty"`
	ResumeBody    *TaskResumeBody `json:"resume_body,omitempty"`
}

// SwarmMessage stores a scrubbed inter-agent relay message, handoff note, or alert on the project board.
type SwarmMessage struct {
	ID         string `json:"id"`
	FromAgent  string `json:"from_agent"`
	ToAgent    string `json:"to_agent,omitempty"` // "" or "all" for swarm-wide broadcast
	Role       string `json:"role,omitempty"`
	TaskID     string `json:"task_id,omitempty"`
	Kind       string `json:"kind"` // note | handoff | blocker | alert | celebrate
	Body       string `json:"body"`
	CreatedUTC string `json:"created_utc"`
}

// BoardStats summarizes column counts, blockers, and cumulative task telemetry on a project board.
type BoardStats struct {
	TodoCount       int     `json:"todo_count"`
	InProgressCount int     `json:"in_progress_count"`
	DoneCount       int     `json:"done_count"`
	BlockedCount    int     `json:"blocked_count"`
	MessageCount    int     `json:"message_count"`
	TotalTokens     int     `json:"total_tokens"`
	TotalCostUSD    float64 `json:"total_cost_usd"`
	TotalDuration   float64 `json:"total_duration_sec"`
}

// SwarmBoard holds the shared 3-column Kanban tasks and inter-agent relay feed for one project.
type SwarmBoard struct {
	ProjectSlug string         `json:"project_slug"`
	TargetURL   string         `json:"target_url,omitempty"`
	Tasks       []SwarmTask    `json:"tasks"`
	Messages    []SwarmMessage `json:"messages"`
	Stats       BoardStats     `json:"stats"`
	UpdatedUTC  string         `json:"updated_utc"`
	LastWALSeq  uint64         `json:"last_wal_seq,omitempty"`
}

type walBoardDelta struct {
	TargetURL  string        `json:"target_url,omitempty"`
	UpdatedUTC string        `json:"updated_utc,omitempty"`
	UpsertTask *SwarmTask    `json:"upsert_task,omitempty"`
	AppendMsg  *SwarmMessage `json:"append_msg,omitempty"`
}

type walRecord struct {
	Seq        uint64         `json:"seq"`
	Op         string         `json:"op"`
	RecordedAt string         `json:"recorded_at"`
	Checksum   string         `json:"checksum"`
	Delta      *walBoardDelta `json:"delta,omitempty"`
	Board      *SwarmBoard    `json:"board,omitempty"`
}

type walCommitReq struct {
	slug  string
	seq   uint64
	op    string
	delta *walBoardDelta
	board *SwarmBoard
	done  chan error
}

type boardWAL struct {
	baseDir          string
	checkDirCapacity func(projDir string) error

	mu               sync.Mutex
	batchWindow      time.Duration
	compactThreshold int
	pending          []*walCommitReq
	flushing         bool
	flushNow         chan struct{}
	flushWaiters     []chan struct{}
	snapshotReady    map[string]bool

	// ioMu serializes disk writes/compactions cleanly outside mu so new commits queue lock-free during fsync.
	ioMu             sync.Mutex
	walCounts        map[string]int
	lastWrittenSeq   map[string]uint64
	lastCompactedSeq map[string]uint64
	latestBoards     map[string]SwarmBoard
	sanitizedOnOpen  map[string]bool
	hasSnapshot      map[string]bool
}

func newBoardWAL(baseDir string, checkCap func(string) error) *boardWAL {
	return &boardWAL{
		baseDir:          baseDir,
		checkDirCapacity: checkCap,
		batchWindow:      walBatchWindow,
		compactThreshold: walCompactThreshold,
		flushNow:         make(chan struct{}, 1),
		snapshotReady:    make(map[string]bool),
		walCounts:        make(map[string]int),
		lastWrittenSeq:   make(map[string]uint64),
		lastCompactedSeq: make(map[string]uint64),
		latestBoards:     make(map[string]SwarmBoard),
		sanitizedOnOpen:  make(map[string]bool),
		hasSnapshot:      make(map[string]bool),
	}
}

func (w *boardWAL) setBatchWindow(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if d < 0 {
		d = 0
	}
	w.batchWindow = d
}

func (w *boardWAL) hasSnapshotHint(slug string) bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	ok := w.snapshotReady[slug]
	w.mu.Unlock()
	return ok
}

func (w *boardWAL) setSnapshotReady(slug string, ready bool) {
	w.mu.Lock()
	if ready {
		w.snapshotReady[slug] = true
	} else {
		delete(w.snapshotReady, slug)
	}
	w.mu.Unlock()
}

type walCommitHandle struct {
	req        *walCommitReq
	shouldLead bool
}

func (w *boardWAL) enqueue(slug string, seq uint64, op string, delta *walBoardDelta, snap *SwarmBoard) *walCommitHandle {
	if w == nil || w.baseDir == "" {
		return nil
	}
	req := &walCommitReq{slug: slug, seq: seq, op: op, delta: delta, board: snap, done: make(chan error, 1)}
	w.mu.Lock()
	w.pending = append(w.pending, req)
	shouldLead := !w.flushing
	if shouldLead {
		w.flushing = true
	} else if len(w.pending) >= walBatchMaxOps {
		select {
		case w.flushNow <- struct{}{}:
		default:
		}
	}
	w.mu.Unlock()
	return &walCommitHandle{req: req, shouldLead: shouldLead}
}

func (w *boardWAL) wait(h *walCommitHandle) error {
	if w == nil || h == nil || h.req == nil {
		return nil
	}
	if h.shouldLead {
		w.runLeaderLoop()
	}
	return <-h.req.done
}

func (s *Store) commitBoardWAL(slug string, seq uint64, op string, delta *walBoardDelta, snap *SwarmBoard) error {
	return s.waitBoardWAL(slug, s.boardWAL.enqueue(slug, seq, op, delta, snap))
}

func (w *boardWAL) runLeaderLoop() {
	firstPass := true
	for {
		w.mu.Lock()
		window := w.batchWindow
		readyNow := !firstPass || len(w.pending) >= walBatchMaxOps || window <= 0 || len(w.flushWaiters) > 0
		w.mu.Unlock()
		firstPass = false

		if !readyNow {
			timer := time.NewTimer(window)
			select {
			case <-w.flushNow:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
			}
		}

		w.mu.Lock()
		batch := w.pending
		w.pending = nil
		waiters := w.flushWaiters
		w.flushWaiters = nil
		w.mu.Unlock()

		if len(batch) > 0 {
			w.flushBatch(batch)
		}
		for _, ch := range waiters {
			close(ch)
		}

		w.mu.Lock()
		if len(w.pending) == 0 && len(w.flushWaiters) == 0 {
			w.flushing = false
			w.mu.Unlock()
			return
		}
		w.mu.Unlock()
	}
}

func (w *boardWAL) drainPending() {
	if w == nil || w.baseDir == "" {
		return
	}
	w.mu.Lock()
	if !w.flushing && len(w.pending) == 0 {
		w.mu.Unlock()
		return
	}
	done := make(chan struct{})
	w.flushWaiters = append(w.flushWaiters, done)
	select {
	case w.flushNow <- struct{}{}:
	default:
	}
	shouldLead := !w.flushing
	if shouldLead {
		w.flushing = true
	}
	w.mu.Unlock()

	if shouldLead {
		w.runLeaderLoop()
	}
	<-done
}

func (w *boardWAL) flushBatch(batch []*walCommitReq) {
	bySlug := make(map[string][]*walCommitReq)
	var slugs []string
	for _, req := range batch {
		if _, exists := bySlug[req.slug]; !exists {
			slugs = append(slugs, req.slug)
		}
		bySlug[req.slug] = append(bySlug[req.slug], req)
	}
	sort.Strings(slugs)

	w.ioMu.Lock()
	defer w.ioMu.Unlock()

	for _, slug := range slugs {
		reqs := bySlug[slug]
		sort.SliceStable(reqs, func(i, j int) bool {
			return reqs[i].seq < reqs[j].seq
		})
		err := w.appendSlugBatchLocked(slug, reqs)
		for _, req := range reqs {
			req.done <- err
		}
	}
}

func (w *boardWAL) appendSlugBatchLocked(slug string, reqs []*walCommitReq) error {
	projDir := filepath.Join(w.baseDir, slug)
	if filepath.Dir(projDir) != w.baseDir || filepath.Base(projDir) != slug {
		return safeStorageErr(ErrBoardStorage, "path", slug, ErrInvalidProjectSlug)
	}

	dirExisted := isExistingDir(projDir)
	walPath := filepath.Join(projDir, walFileName)
	if dirExisted {
		if !w.sanitizedOnOpen[slug] {
			base, bErr := loadBoardFileReadOnly(w.baseDir, slug)
			if bErr != nil {
				return bErr
			}
			if base != nil {
				if base.LastWALSeq > w.lastCompactedSeq[slug] {
					w.lastCompactedSeq[slug] = base.LastWALSeq
				}
				w.latestBoards[slug] = cloneSwarmBoard(base)
				w.hasSnapshot[slug] = true
				w.setSnapshotReady(slug, true)
			}
			if info, lErr := os.Lstat(walPath); lErr == nil {
				if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
					return safeStorageErr(ErrBoardStorage, "invalid", slug+"/"+walFileName, errors.New("non-regular WAL file"))
				}
				if info.Size() > 0 {
					recBoard, maxSeq, replayed, rErr := replayBoardWALReadOnly(w.baseDir, slug, base)
					if rErr != nil {
						return rErr
					}
					if replayed && recBoard != nil {
						if maxSeq > recBoard.LastWALSeq {
							recBoard.LastWALSeq = maxSeq
						}
						if cErr := w.compactSlugLocked(slug, *recBoard); cErr != nil {
							return cErr
						}
					} else {
						if tErr := writeFileAtomic(walPath, nil); tErr != nil {
							return safeStorageErr(ErrBoardStorage, "compact", slug+"/"+walFileName, tErr)
						}
						_ = syncDir(projDir)
					}
				}
			}
		} else if info, lErr := os.Lstat(walPath); lErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return safeStorageErr(ErrBoardStorage, "invalid", slug+"/"+walFileName, errors.New("non-regular WAL file"))
			}
		}
	}

	active := make([]*walCommitReq, 0, len(reqs))
	for _, req := range reqs {
		if req.seq > w.lastCompactedSeq[slug] {
			active = append(active, req)
		}
	}
	if len(active) == 0 {
		w.sanitizedOnOpen[slug] = true
		return nil
	}

	var buf bytes.Buffer
	nowUTC := time.Now().UTC().Format(time.RFC3339Nano)
	latestBoard, hasLatest := w.latestBoards[slug]
	if hasLatest {
		latestBoard = cloneSwarmBoard(&latestBoard)
	}
	var latestSeq uint64
	for _, req := range active {
		var rec walRecord
		if req.delta != nil && (w.hasSnapshot[slug] || hasLatest) {
			rec = walRecord{Seq: req.seq, Op: req.op, RecordedAt: nowUTC, Delta: req.delta}
			if !hasLatest {
				latestBoard = emptySwarmBoard(slug, req.delta.TargetURL)
				hasLatest = true
			}
			applyWALDelta(&latestBoard, slug, req.seq, req.delta)
		} else if req.board != nil {
			snap := cloneSwarmBoard(req.board)
			snap.LastWALSeq = req.seq
			rec = walRecord{Seq: req.seq, Op: req.op, RecordedAt: nowUTC, Board: &snap}
			latestBoard = cloneSwarmBoard(&snap)
			hasLatest = true
		} else if req.delta != nil {
			latestBoard = emptySwarmBoard(slug, req.delta.TargetURL)
			applyWALDelta(&latestBoard, slug, req.seq, req.delta)
			hasLatest = true
			snap := cloneSwarmBoard(&latestBoard)
			rec = walRecord{Seq: req.seq, Op: req.op, RecordedAt: nowUTC, Board: &snap}
		}
		line, err := encodeWALRecord(rec)
		if err != nil {
			return safeStorageErr(ErrBoardStorage, "marshal", slug+"/"+walFileName, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		if req.seq >= latestSeq {
			latestSeq = req.seq
		}
	}

	if !dirExisted {
		if w.checkDirCapacity != nil {
			if capErr := w.checkDirCapacity(projDir); capErr != nil {
				return safeStorageErr(ErrBoardStorage, "mkdir", slug, capErr)
			}
		}
		if mkErr := os.MkdirAll(projDir, 0o700); mkErr != nil {
			return safeStorageErr(ErrBoardStorage, "mkdir", slug, mkErr)
		}
	}

	f, err := os.OpenFile(walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		if !dirExisted {
			_ = os.Remove(projDir)
		}
		return safeStorageErr(ErrBoardStorage, "open", slug+"/"+walFileName, err)
	}
	var origSize int64
	if fi, sErr := f.Stat(); sErr == nil {
		origSize = fi.Size()
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Truncate(origSize)
		_ = f.Sync()
		_ = f.Close()
		w.sanitizedOnOpen[slug] = false
		if !dirExisted {
			_ = os.Remove(walPath)
			_ = os.Remove(projDir)
		}
		return safeStorageErr(ErrBoardStorage, "write", slug+"/"+walFileName, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(origSize)
		_ = f.Close()
		w.sanitizedOnOpen[slug] = false
		if !dirExisted {
			_ = os.Remove(walPath)
			_ = os.Remove(projDir)
		}
		return safeStorageErr(ErrBoardStorage, "sync", slug+"/"+walFileName, err)
	}
	if err := f.Close(); err != nil {
		w.sanitizedOnOpen[slug] = false
		return safeStorageErr(ErrBoardStorage, "close", slug+"/"+walFileName, err)
	}
	w.sanitizedOnOpen[slug] = true

	if hasLatest && latestSeq >= w.lastWrittenSeq[slug] {
		w.lastWrittenSeq[slug] = latestSeq
		w.latestBoards[slug] = latestBoard
	}
	w.walCounts[slug] += len(active)

	if !w.hasSnapshot[slug] {
		boardPath := filepath.Join(projDir, "board.json")
		_, boardStatErr := os.Lstat(boardPath)
		if errors.Is(boardStatErr, os.ErrNotExist) {
			snap := w.latestBoards[slug]
			if w.lastWrittenSeq[slug] > snap.LastWALSeq {
				snap.LastWALSeq = w.lastWrittenSeq[slug]
			}
			if raw, mErr := json.MarshalIndent(&snap, "", "  "); mErr == nil {
				if writeFileAtomic(boardPath, append(raw, '\n')) == nil {
					_ = syncDir(projDir)
					if snap.LastWALSeq > w.lastCompactedSeq[slug] {
						w.lastCompactedSeq[slug] = snap.LastWALSeq
					}
					w.hasSnapshot[slug] = true
					w.setSnapshotReady(slug, true)
				}
			}
		} else if boardStatErr == nil {
			w.hasSnapshot[slug] = true
			w.setSnapshotReady(slug, true)
		}
	}

	if w.walCounts[slug] >= w.compactThreshold {
		if cErr := w.compactSlugLocked(slug, w.latestBoards[slug]); cErr != nil {
			return cErr
		}
	}
	return nil
}

func (w *boardWAL) compactSlug(slug string, fallbackBoard *SwarmBoard) error {
	if w == nil || w.baseDir == "" {
		return nil
	}
	w.drainPending()
	w.ioMu.Lock()
	defer w.ioMu.Unlock()

	snap, ok := w.latestBoards[slug]
	if !ok {
		if fallbackBoard == nil {
			return nil
		}
		snap = *fallbackBoard
	}
	return w.compactSlugLocked(slug, snap)
}

func (w *boardWAL) compactSlugLocked(slug string, snap SwarmBoard) error {
	projDir := filepath.Join(w.baseDir, slug)
	if filepath.Dir(projDir) != w.baseDir || filepath.Base(projDir) != slug {
		return safeStorageErr(ErrBoardStorage, "path", slug, ErrInvalidProjectSlug)
	}
	if !isExistingDir(projDir) {
		return nil
	}
	if w.lastWrittenSeq[slug] > snap.LastWALSeq {
		snap.LastWALSeq = w.lastWrittenSeq[slug]
	}
	raw, err := json.MarshalIndent(&snap, "", "  ")
	if err != nil {
		return safeStorageErr(ErrBoardStorage, "marshal", slug+"/board.json", err)
	}
	boardPath := filepath.Join(projDir, "board.json")
	if err := writeFileAtomic(boardPath, append(raw, '\n')); err != nil {
		return safeStorageErr(ErrBoardStorage, "write", slug+"/board.json", err)
	}
	if err := syncDir(projDir); err != nil {
		return safeStorageErr(ErrBoardStorage, "sync", slug, err)
	}
	if snap.LastWALSeq > w.lastCompactedSeq[slug] {
		w.lastCompactedSeq[slug] = snap.LastWALSeq
	}
	w.latestBoards[slug] = cloneSwarmBoard(&snap)
	w.hasSnapshot[slug] = true
	w.setSnapshotReady(slug, true)
	walPath := filepath.Join(projDir, walFileName)
	if info, err := os.Lstat(walPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return safeStorageErr(ErrBoardStorage, "compact", slug+"/"+walFileName, errors.New("non-regular WAL file"))
		}
		if err := os.Truncate(walPath, 0); err != nil {
			return safeStorageErr(ErrBoardStorage, "compact", slug+"/"+walFileName, err)
		}
	}
	w.walCounts[slug] = 0
	return nil
}

func applyWALDelta(b *SwarmBoard, slug string, seq uint64, d *walBoardDelta) {
	if b == nil || d == nil {
		return
	}
	if b.ProjectSlug == "" {
		b.ProjectSlug = slug
	}
	if d.TargetURL != "" {
		b.TargetURL = d.TargetURL
	}
	if d.UpdatedUTC != "" {
		b.UpdatedUTC = d.UpdatedUTC
	}
	if d.UpsertTask != nil {
		t := cloneSwarmTask(*d.UpsertTask)
		idx := findTaskIndex(b.Tasks, t.ID)
		if idx >= 0 {
			b.Tasks[idx] = t
		} else {
			if len(b.Tasks) >= maxBoardTasks {
				evictOldestBoardTask(&b.Tasks)
			}
			b.Tasks = append(b.Tasks, t)
		}
	}
	if d.AppendMsg != nil {
		b.Messages = append(b.Messages, *d.AppendMsg)
		if len(b.Messages) > maxBoardMessages {
			b.Messages = b.Messages[len(b.Messages)-maxBoardMessages:]
		}
	}
	if seq > b.LastWALSeq {
		b.LastWALSeq = seq
	}
	recomputeBoardStats(b)
}

func loadBoardFileReadOnly(baseDir, slug string) (*SwarmBoard, error) {
	if baseDir == "" {
		return nil, nil
	}
	path := filepath.Join(baseDir, slug, "board.json")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, safeStorageErr(ErrBoardStorage, "read", slug+"/board.json", err)
	}
	var loaded SwarmBoard
	if uErr := json.Unmarshal(raw, &loaded); uErr != nil {
		return nil, safeStorageErr(ErrBoardStorage, "corrupt", slug+"/board.json", uErr)
	}
	return &loaded, nil
}

func encodeWALRecord(rec walRecord) ([]byte, error) {
	if rec.Delta != nil {
		rec.Board = nil
		deltaBytes, err := json.Marshal(rec.Delta)
		if err != nil {
			return nil, err
		}
		rec.Checksum = walRecordChecksum(rec.Seq, "delta:"+rec.Op, rec.RecordedAt, deltaBytes)
		return json.Marshal(rec)
	}
	if rec.Board == nil {
		return nil, errors.New("empty WAL record")
	}
	boardBytes, err := json.Marshal(*rec.Board)
	if err != nil {
		return nil, err
	}
	rec.Checksum = walRecordChecksum(rec.Seq, rec.Op, rec.RecordedAt, boardBytes)
	return json.Marshal(rec)
}

func walRecordChecksum(seq uint64, op, recordedAt string, payload []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d\x00%s\x00%s\x00", seq, op, recordedAt)
	_, _ = h.Write(payload)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

func verifyWALRecord(rec walRecord) bool {
	if rec.Checksum == "" {
		return false
	}
	if rec.Delta != nil && rec.Board == nil {
		deltaBytes, err := json.Marshal(rec.Delta)
		if err != nil {
			return false
		}
		return rec.Checksum == walRecordChecksum(rec.Seq, "delta:"+rec.Op, rec.RecordedAt, deltaBytes)
	}
	if rec.Delta == nil && rec.Board != nil {
		boardBytes, err := json.Marshal(*rec.Board)
		if err != nil {
			return false
		}
		return rec.Checksum == walRecordChecksum(rec.Seq, rec.Op, rec.RecordedAt, boardBytes)
	}
	return false
}

// replayBoardWALReadOnly reads swarm_board.wal without modifying disk, supporting both v4 compact deltas and legacy full snapshots.
func replayBoardWALReadOnly(baseDir, slug string, base *SwarmBoard) (*SwarmBoard, uint64, bool, error) {
	var baseSeq uint64
	if base != nil {
		baseSeq = base.LastWALSeq
	}
	if baseDir == "" {
		return base, baseSeq, false, nil
	}
	walPath := filepath.Join(baseDir, slug, walFileName)
	info, err := os.Lstat(walPath)
	if errors.Is(err, os.ErrNotExist) {
		return base, baseSeq, false, nil
	}
	if err != nil {
		return nil, 0, false, safeStorageErr(ErrBoardStorage, "stat", slug+"/"+walFileName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, 0, false, safeStorageErr(ErrBoardStorage, "invalid", slug+"/"+walFileName, errors.New("non-regular WAL file"))
	}
	f, err := os.Open(walPath)
	if err != nil {
		return nil, 0, false, safeStorageErr(ErrBoardStorage, "open", slug+"/"+walFileName, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, walMaxFileBytes+1))
	if err != nil {
		return nil, 0, false, safeStorageErr(ErrBoardStorage, "read", slug+"/"+walFileName, err)
	}
	if len(raw) > walMaxFileBytes {
		return nil, 0, false, safeStorageErr(ErrBoardStorage, "size", slug+"/"+walFileName, errors.New("WAL exceeds size cap"))
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return base, baseSeq, false, nil
	}

	rawLines := bytes.Split(raw, []byte{'\n'})
	lines := make([][]byte, 0, len(rawLines))
	for _, ln := range rawLines {
		if trimmed := bytes.TrimSpace(ln); len(trimmed) > 0 {
			lines = append(lines, trimmed)
		}
	}
	if len(lines) == 0 {
		return base, baseSeq, false, nil
	}

	var (
		recovered *SwarmBoard
		maxSeq    = baseSeq
		replayed  bool
	)
	if base != nil {
		cp := cloneSwarmBoard(base)
		recovered = &cp
	}
	for i, line := range lines {
		isTail := i == len(lines)-1
		var rec walRecord
		if uErr := json.Unmarshal(line, &rec); uErr != nil || !verifyWALRecord(rec) {
			if isTail {
				break
			}
			return nil, 0, false, safeStorageErr(ErrBoardStorage, "corrupt", slug+"/"+walFileName, errors.New("corrupt interior WAL record"))
		}
		if recovered == nil || rec.Seq > maxSeq {
			if rec.Delta != nil {
				if recovered == nil {
					empty := emptySwarmBoard(slug, rec.Delta.TargetURL)
					recovered = &empty
				}
				applyWALDelta(recovered, slug, rec.Seq, rec.Delta)
			} else if rec.Board != nil {
				b := cloneSwarmBoard(rec.Board)
				if b.LastWALSeq < rec.Seq {
					b.LastWALSeq = rec.Seq
				}
				recovered = &b
			}
			maxSeq = rec.Seq
			replayed = true
		}
	}
	return recovered, maxSeq, replayed, nil
}

func (s *Store) initBoardWAL() {
	s.boardWAL = newBoardWAL(s.baseDir, s.checkNewDiskProjectCapacityLocked)
}

func (s *Store) setBoardWALBatchWindow(d time.Duration) {
	if s != nil && s.boardWAL != nil {
		s.boardWAL.setBatchWindow(d)
	}
}

// FlushBoardWAL flushes pending group-commit WAL entries and atomically compacts swarm_board.wal into board.json for projectSlug.
func (s *Store) FlushBoardWAL(projectSlug string) error {
	if s == nil || s.boardWAL == nil || s.baseDir == "" {
		return nil
	}
	slug, err := resolveProofProjectSlug(projectSlug)
	if err != nil {
		return err
	}
	s.boardMu.Lock()
	var fallback *SwarmBoard
	if b, ok := s.boards[slug]; ok && b != nil {
		cp := cloneSwarmBoard(b)
		fallback = &cp
	}
	s.boardMu.Unlock()
	return s.boardWAL.compactSlug(slug, fallback)
}
