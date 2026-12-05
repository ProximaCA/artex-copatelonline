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
)

const (
	walFileName         = "swarm_board.wal"
	walBatchWindow      = 5 * time.Millisecond
	walBatchMaxOps      = 64
	walCompactThreshold = 64
	walMaxFileBytes     = 64 << 20
)

type walRecord struct {
	Seq        uint64     `json:"seq"`
	Op         string     `json:"op"`
	RecordedAt string     `json:"recorded_at"`
	Checksum   string     `json:"checksum"`
	Board      SwarmBoard `json:"board"`
}

type walCommitReq struct {
	slug  string
	seq   uint64
	op    string
	board SwarmBoard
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

	// ioMu serializes disk writes/compactions cleanly outside mu so new commits queue lock-free during fsync.
	ioMu             sync.Mutex
	walCounts        map[string]int
	lastWrittenSeq   map[string]uint64
	lastCompactedSeq map[string]uint64
	latestBoards     map[string]SwarmBoard
	sanitizedOnOpen  map[string]bool
}

func newBoardWAL(baseDir string, checkCap func(string) error) *boardWAL {
	return &boardWAL{
		baseDir:          baseDir,
		checkDirCapacity: checkCap,
		batchWindow:      walBatchWindow,
		compactThreshold: walCompactThreshold,
		flushNow:         make(chan struct{}, 1),
		walCounts:        make(map[string]int),
		lastWrittenSeq:   make(map[string]uint64),
		lastCompactedSeq: make(map[string]uint64),
		latestBoards:     make(map[string]SwarmBoard),
		sanitizedOnOpen:  make(map[string]bool),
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

func (w *boardWAL) commit(slug string, seq uint64, op string, snap SwarmBoard) error {
	if w == nil || w.baseDir == "" {
		return nil
	}
	req := &walCommitReq{
		slug:  slug,
		seq:   seq,
		op:    op,
		board: snap,
		done:  make(chan error, 1),
	}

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

	if shouldLead {
		w.runLeaderLoop()
	}
	return <-req.done
}

func (w *boardWAL) runLeaderLoop() {
	for {
		w.mu.Lock()
		window := w.batchWindow
		readyNow := len(w.pending) >= walBatchMaxOps || window <= 0 || len(w.flushWaiters) > 0
		w.mu.Unlock()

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

	dirExisted := false
	if info, statErr := os.Stat(projDir); statErr == nil && info.IsDir() {
		dirExisted = true
	}

	walPath := filepath.Join(projDir, walFileName)
	if dirExisted {
		if !w.sanitizedOnOpen[slug] {
			base, bErr := loadBoardFileReadOnly(w.baseDir, slug)
			if bErr != nil {
				return bErr
			}
			if base != nil && base.LastWALSeq > w.lastCompactedSeq[slug] {
				w.lastCompactedSeq[slug] = base.LastWALSeq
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
						// Cleanly compact any pre-existing newer WAL (including any torn tail) before appending new entries.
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
	latestReq := active[len(active)-1]
	nowUTC := time.Now().UTC().Format(time.RFC3339Nano)
	for _, req := range active {
		boardSnap := req.board
		boardSnap.LastWALSeq = req.seq
		line, err := encodeWALRecord(walRecord{
			Seq:        req.seq,
			Op:         req.op,
			RecordedAt: nowUTC,
			Board:      boardSnap,
		})
		if err != nil {
			return safeStorageErr(ErrBoardStorage, "marshal", slug+"/"+walFileName, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		if req.seq >= latestReq.seq {
			latestReq = req
			latestReq.board = boardSnap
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

	if latestReq.seq >= w.lastWrittenSeq[slug] {
		w.lastWrittenSeq[slug] = latestReq.seq
		w.latestBoards[slug] = latestReq.board
	}
	w.walCounts[slug] += len(active)

	boardPath := filepath.Join(projDir, "board.json")
	_, boardStatErr := os.Lstat(boardPath)
	needInitialSnapshot := errors.Is(boardStatErr, os.ErrNotExist)
	if needInitialSnapshot {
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
			}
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
	if info, err := os.Stat(projDir); err != nil || !info.IsDir() {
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
	walPath := filepath.Join(projDir, walFileName)
	if _, err := os.Lstat(walPath); err == nil {
		if err := writeFileAtomic(walPath, nil); err != nil {
			return safeStorageErr(ErrBoardStorage, "compact", slug+"/"+walFileName, err)
		}
		_ = syncDir(projDir)
	}
	w.walCounts[slug] = 0
	return nil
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
	boardBytes, err := json.Marshal(rec.Board)
	if err != nil {
		return nil, err
	}
	rec.Checksum = walRecordChecksum(rec.Seq, rec.Op, rec.RecordedAt, boardBytes)
	return json.Marshal(rec)
}

func walRecordChecksum(seq uint64, op, recordedAt string, boardBytes []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d\x00%s\x00%s\x00", seq, op, recordedAt)
	_, _ = h.Write(boardBytes)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8])
}

func verifyWALRecord(rec walRecord) bool {
	if rec.Checksum == "" {
		return false
	}
	boardBytes, err := json.Marshal(rec.Board)
	if err != nil {
		return false
	}
	return rec.Checksum == walRecordChecksum(rec.Seq, rec.Op, rec.RecordedAt, boardBytes)
}

// replayBoardWALReadOnly reads swarm_board.wal without modifying disk, discarding a torn/partial trailing line gracefully.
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
		recovered = base
		maxSeq    = baseSeq
		replayed  bool
	)
	for i, line := range lines {
		isTail := i == len(lines)-1
		var rec walRecord
		if uErr := json.Unmarshal(line, &rec); uErr != nil || !verifyWALRecord(rec) {
			if isTail {
				// Graceful crash recovery: discard incomplete or torn trailing WAL line.
				break
			}
			return nil, 0, false, safeStorageErr(ErrBoardStorage, "corrupt", slug+"/"+walFileName, errors.New("corrupt interior WAL record"))
		}
		if recovered == nil || rec.Seq > maxSeq {
			b := rec.Board
			if b.LastWALSeq < rec.Seq {
				b.LastWALSeq = rec.Seq
			}
			recovered = &b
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
