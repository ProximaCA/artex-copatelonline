(function () {
  'use strict';

  var STORAGE_KEY = 'copatel_admin_key';
  var STATS_STORAGE_KEY = 'copatel_admin_token';

  var appState = {
    mode: 'demo',
    token: '',
    projectSlug: 'demo-arena',
    lastEventID: 0,
    sseFrames: 0,
    sseBackoffMS: 1000,
    reconnectTimer: 0,
    reconcileTimer: 0,
    abortController: null,
    pollTimer: 0,
    snapshot: null,
    recorder: null,
    recordTimer: 0
  };

  function byID(id) { return document.getElementById(id); }

  function setText(id, val) {
    var el = byID(id);
    if (el) el.textContent = String(val == null ? '' : val);
  }

  function readHashKey() {
    var match = window.location.hash.match(/(?:^#|[&#])key=([^&]+)/);
    if (match && match[1]) {
      try {
        var decoded = decodeURIComponent(match[1]);
        window.sessionStorage.setItem(STORAGE_KEY, decoded);
        window.history.replaceState(null, '', window.location.pathname + window.location.search);
        return { token: decoded, fromHash: true };
      } catch (_) {
        return { token: '', fromHash: false };
      }
    }
    try {
      var stored = window.sessionStorage.getItem(STORAGE_KEY) || window.sessionStorage.getItem(STATS_STORAGE_KEY) || '';
      return { token: stored, fromHash: false };
    } catch (_) {
      return { token: '', fromHash: false };
    }
  }

  function authHeaders(extra) {
    var headers = {};
    if (appState.token) headers.Authorization = 'Bearer ' + appState.token;
    if (extra) {
      Object.keys(extra).forEach(function (k) { headers[k] = extra[k]; });
    }
    return headers;
  }

  function setStatusPill(text, kind) {
    var pill = byID('stream-status');
    if (!pill) return;
    pill.textContent = text;
    pill.className = 'status-pill ' + (kind || 'status-demo');
  }

  function renderAll(snap) {
    appState.snapshot = snap;
    if (window.CopatelColony) {
      window.CopatelColony.renderDeck(snap, appState.sseFrames);
      window.CopatelColony.syncAgents(snap.agents || [], appState.mode);
    }
    if (window.CopatelGraph && snap.graph) {
      window.CopatelGraph.setGraph(snap.graph);
    }
  }

  function sumAcceptedProofEV(receipts) {
    var total = 0;
    if (!Array.isArray(receipts)) return 0;
    for (var i = 0; i < receipts.length; i++) {
      var p = receipts[i];
      var v = p && typeof p.verdict === 'object' && p.verdict !== null ? p.verdict : null;
      if (v && v.accepted && Number(v.expected_value_usd) > 0) total += Number(v.expected_value_usd);
    }
    return total;
  }

  function appendSparklinePoint(snap, cost, ev, lambdaVal) {
    if (!snap) return;
    if (!Array.isArray(snap.sparkline)) snap.sparkline = [];
    snap.sparkline.push({ cost: Number(cost) || 0, ev: Number(ev) || 0, lambda: Number(lambdaVal) || 0 });
    if (snap.sparkline.length > 60) snap.sparkline.shift();
  }

  function replayActive() {
    return Boolean(window.CopatelControls && window.CopatelControls.isReplayActive());
  }

  function scheduleLiveReconcile() {
    if (appState.reconcileTimer || appState.mode !== 'live' || replayActive()) return;
    appState.reconcileTimer = window.setTimeout(function () {
      appState.reconcileTimer = 0;
      refreshLive(false);
    }, 1500);
  }

  function refreshLive(showErrors) {
    if (!appState.token) return Promise.resolve();
    var slug = appState.projectSlug && appState.projectSlug !== 'demo-arena' ? appState.projectSlug : '';
    var ovURL = '/api/v1/swarm/overview' + (slug ? '?project=' + encodeURIComponent(slug) : '');
    return window.fetch(ovURL, { headers: authHeaders() })
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
      })
      .then(function (ov) {
        var activeSlug = (ov.active_board && ov.active_board.project_slug) || slug || '';
        if (activeSlug) appState.projectSlug = activeSlug;
        var tasks = ov.active_board && Array.isArray(ov.active_board.tasks) ? ov.active_board.tasks : [];
        var agents = Array.isArray(ov.agents) ? ov.agents : [];
        var sessions = Array.isArray(ov.active_sessions) ? ov.active_sessions : [];
        var s0 = sessions.length ? sessions[0] : null;
        var spentUSD = s0
          ? (Number(s0.wave1_spent_usd || 0) + Number(s0.wave2_spent_usd || 0))
          : (ov.operator ? Number(ov.operator.total_cost_usd || 0) : 0);
        var budgetUSD = s0 && s0.plan && Number(s0.plan.total_budget_usd) > 0 ? Number(s0.plan.total_budget_usd) : 12;
        var prevLive = appState.snapshot && appState.snapshot.mode === 'live' ? appState.snapshot : null;
        var nextSlug = activeSlug || 'no-project';
        var sameProject = Boolean(prevLive && prevLive.projectSlug === nextSlug);
        var existingProofs = (sameProject && Array.isArray(prevLive.proofs)) ? prevLive.proofs : [];
        var existingGraph = (sameProject && prevLive.graph) ? prevLive.graph : { nodes: [], edges: [] };
        var existingSpark = (sameProject && Array.isArray(prevLive.sparkline)) ? prevLive.sparkline.slice() : [{ cost: 0, ev: 0, lambda: 0 }];
        var operatorEV = ov.operator && Number(ov.operator.total_ev_usd) > 0 ? Number(ov.operator.total_ev_usd) : 0;
        var verifiedEV = operatorEV > 0 ? operatorEV : sumAcceptedProofEV(existingProofs);
        var shadowPrice = s0 && Number(s0.shadow_price) > 0 ? Number(s0.shadow_price) : 0;

        var snap = {
          mode: 'live',
          projectSlug: activeSlug || 'no-project',
          regime: s0 && s0.policy_mode ? s0.policy_mode : ((s0 && s0.plan && s0.plan.regime) || 'thompson_whittle'),
          costUSD: spentUSD,
          budgetUSD: budgetUSD,
          verifiedEV: verifiedEV,
          shadowPrice: shadowPrice,
          meshNodes: agents.length,
          operator: ov.operator || { operator_name: 'Operator', level: 1, title: '' },
          agents: agents,
          tasks: tasks,
          achievements: ov.operator && Array.isArray(ov.operator.achievements) ? ov.operator.achievements : [],
          proofs: existingProofs,
          graph: existingGraph,
          sparkline: existingSpark
        };
        var lastPt = existingSpark[existingSpark.length - 1];
        if (!lastPt || lastPt.cost !== spentUSD || lastPt.ev !== verifiedEV) {
          appendSparklinePoint(snap, spentUSD, verifiedEV, shadowPrice);
        }
        if (!replayActive()) renderAll(snap);
        return Promise.all([refreshProofs(activeSlug), refreshGraph(activeSlug)]);
      })
      .catch(function (err) {
        if (showErrors) {
          setStatusPill('AUTH / FETCH ERR', 'status-error');
          setText('export-status', 'Live sync failed: ' + err.message);
        }
      });
  }

  function refreshProofs(slug) {
    if (!appState.token || !slug || slug === 'demo-arena' || slug === 'no-project') return Promise.resolve();
    return window.fetch('/api/v1/projects/' + encodeURIComponent(slug) + '/proofs', { headers: authHeaders() })
      .then(function (resp) { return resp.ok ? resp.json() : { receipts: [] }; })
      .then(function (data) {
        if (!appState.snapshot || appState.mode !== 'live' || appState.snapshot.projectSlug !== slug) return;
        var receipts = (data && Array.isArray(data.receipts)) ? data.receipts : [];
        appState.snapshot.proofs = receipts;
        var proofEV = sumAcceptedProofEV(receipts);
        if (proofEV > appState.snapshot.verifiedEV) appState.snapshot.verifiedEV = proofEV;
        if (!replayActive()) window.CopatelColony.renderDeck(appState.snapshot, appState.sseFrames);
      })
      .catch(function () {});
  }

  function refreshGraph(slug) {
    if (!appState.token || !slug || slug === 'demo-arena' || slug === 'no-project') return Promise.resolve();
    return window.fetch('/api/v1/projects/' + encodeURIComponent(slug) + '/graph', { headers: authHeaders() })
      .then(function (resp) { return resp.ok ? resp.json() : null; })
      .then(function (data) {
        if (!appState.snapshot || appState.mode !== 'live' || appState.snapshot.projectSlug !== slug) return;
        var g = (data && data.snapshot) ? data.snapshot : { nodes: [], edges: [] };
        appState.snapshot.graph = g;
        if (data && data.summary && Number(data.summary.max_expected_impact_usd) >= 0) {
          setText('graph-impact-pill', 'Max EV $' + Math.round(Number(data.summary.max_expected_impact_usd)).toLocaleString('en-US'));
        }
        if (window.CopatelGraph && !replayActive()) window.CopatelGraph.setGraph(g);
      })
      .catch(function () {});
  }

  function applySSEDelta(evType, rawJSON) {
    var envelope = null;
    if (rawJSON) {
      try { envelope = JSON.parse(rawJSON); } catch (_) { envelope = null; }
    }
    var payload = (envelope && typeof envelope === 'object' && envelope.payload && typeof envelope.payload === 'object')
      ? envelope.payload
      : envelope;
    if (evType === 'config_updated' && payload && payload.config && window.CopatelControls) {
      window.CopatelControls.applyConfigState(payload.config, payload.spend);
      return;
    }
    var snap = appState.snapshot;
    if (!snap) return;

    if (evType === 'board.delta' && payload && payload.task) {
      var t = payload.task;
      var tasks = Array.isArray(snap.tasks) ? snap.tasks.slice() : [];
      var found = false;
      for (var i = 0; i < tasks.length; i++) {
        if (tasks[i].id === t.id) { tasks[i] = t; found = true; break; }
      }
      if (!found) tasks.push(t);
      snap.tasks = tasks;
      if (payload.project_slug) snap.projectSlug = payload.project_slug;
      if (!replayActive()) window.CopatelColony.renderDeck(snap, appState.sseFrames);
      return;
    }

    if (evType === 'proof_sealed' && payload) {
      var evAdd = Number(payload.expected_value_usd) || 0;
      if (payload.accepted && evAdd > 0) snap.verifiedEV = (Number(snap.verifiedEV) || 0) + evAdd;
      appendSparklinePoint(snap, snap.costUSD, snap.verifiedEV, snap.shadowPrice);
      if (!replayActive()) window.CopatelColony.renderDeck(snap, appState.sseFrames);
      refreshProofs(payload.project_slug || appState.projectSlug);
      return;
    }

    if (payload && typeof payload.cost_usd === 'number' && typeof payload.ev_usd === 'number') {
      snap.costUSD = payload.cost_usd;
      snap.verifiedEV = payload.ev_usd;
      if (typeof payload.shadow_price === 'number') snap.shadowPrice = payload.shadow_price;
      appendSparklinePoint(snap, snap.costUSD, snap.verifiedEV, snap.shadowPrice);
      if (!replayActive()) window.CopatelColony.renderDeck(snap, appState.sseFrames);
      return;
    }

    if (evType === 'finding.recorded' || evType === 'crdt.merged' || evType.indexOf('node.') === 0) {
      scheduleLiveReconcile();
    }
  }

  function stopLiveStream() {
    if (appState.abortController) { appState.abortController.abort(); appState.abortController = null; }
    if (appState.pollTimer) { window.clearInterval(appState.pollTimer); appState.pollTimer = 0; }
    if (appState.reconnectTimer) { window.clearTimeout(appState.reconnectTimer); appState.reconnectTimer = 0; }
    if (appState.reconcileTimer) { window.clearTimeout(appState.reconcileTimer); appState.reconcileTimer = 0; }
  }

  function startSSEStream() {
    stopLiveStream();
    if (!appState.token) {
      setStatusPill('TOKEN REQUIRED', 'status-error');
      return;
    }
    appState.mode = 'live';
    var modeBtn = byID('btn-mode-toggle');
    if (modeBtn) modeBtn.textContent = 'Switch to Demo';

    var ctrl = new window.AbortController();
    appState.abortController = ctrl;
    var hdrs = authHeaders({ Accept: 'text/event-stream' });
    if (appState.lastEventID > 0) hdrs['Last-Event-ID'] = String(appState.lastEventID);

    setStatusPill('CONNECTING SSE', 'status-demo');
    window.fetch('/api/v1/swarm/stream', { headers: hdrs, signal: ctrl.signal })
      .then(function (resp) {
        if (resp.status === 401 || resp.status === 403) {
          var authErr = new Error('Unauthorized (check Bearer token)');
          authErr.fatalAuth = true;
          throw authErr;
        }
        if (!resp.ok || !resp.body) throw new Error('Stream unavailable');
        appState.sseBackoffMS = 1000;
        setStatusPill('LIVE SSE', 'status-live');
        refreshLive(false);
        if (window.CopatelControls) window.CopatelControls.refreshConfig(authHeaders, Boolean(appState.token));
        return consumeReadableSSE(resp.body.getReader(), ctrl.signal);
      })
      .catch(function (err) {
        if (ctrl.signal.aborted) return;
        if (err && err.fatalAuth) {
          setStatusPill('AUTH FAILED', 'status-error');
          setText('export-status', err.message);
          return;
        }
        var waitMS = appState.sseBackoffMS;
        appState.sseBackoffMS = Math.min(15000, appState.sseBackoffMS * 2);
        setStatusPill('RECONNECTING ' + Math.round(waitMS / 1000) + 's', 'status-demo');
        setText('export-status', 'SSE fallback (' + err.message + ') — retrying SSE in ' + Math.round(waitMS / 1000) + 's.');
        refreshLive(false);
        appState.pollTimer = window.setInterval(function () { refreshLive(false); }, 5000);
        appState.reconnectTimer = window.setTimeout(function () {
          appState.reconnectTimer = 0;
          if (appState.mode === 'live') startSSEStream();
        }, waitMS);
      });
  }

  function consumeReadableSSE(reader, signal) {
    var decoder = new window.TextDecoder();
    var buf = '';
    var curID = 0;
    var curType = '';
    var dataLines = [];

    function dispatchFrame() {
      if (!curType && dataLines.length === 0) return;
      appState.sseFrames++;
      if (curID > appState.lastEventID) appState.lastEventID = curID;
      setText('hud-mesh-sub', String(appState.sseFrames) + ' SSE frames');
      setText('colony-event-ticker', 'SSE ' + (curType || 'event') + ' #' + String(curID || appState.sseFrames));
      if (window.CopatelColony) {
        var zone = curType.indexOf('proof') >= 0 ? 'vault' : (curType.indexOf('finding') >= 0 ? 'exploit' : 'bandit');
        window.CopatelColony.triggerRipple(zone, curType.toUpperCase());
      }
      applySSEDelta(curType, dataLines.join('\n'));
      curID = 0;
      curType = '';
      dataLines = [];
    }

    function pump() {
      return reader.read().then(function (chunk) {
        if (signal.aborted) return;
        if (chunk.done) return Promise.reject(new Error('sse_eof'));
        buf += decoder.decode(chunk.value, { stream: true });
        var lines = buf.split('\n');
        buf = lines.pop() || '';
        for (var i = 0; i < lines.length; i++) {
          var line = lines[i].replace(/\r$/, '');
          if (line === '') dispatchFrame();
          else if (line.charAt(0) === ':') continue;
          else if (line.indexOf('id:') === 0) curID = parseInt(line.slice(3).trim(), 10) || curID;
          else if (line.indexOf('event:') === 0) curType = line.slice(6).trim();
          else if (line.indexOf('data:') === 0) dataLines.push(line.slice(5).trim());
        }
        return pump();
      });
    }
    return pump();
  }

  function downloadBlob(blob, filename) {
    var url = window.URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(function () { window.URL.revokeObjectURL(url); }, 1000);
  }

  function exportProofCardPNG() {
    var off = document.createElement('canvas');
    off.width = 1200;
    off.height = 675;
    var c = off.getContext('2d');
    var snap = appState.snapshot || window.CopatelColony.createDemoSnapshot();
    var ps = window.CopatelColony.computeProofStats(snap.proofs);
    var lambdaLabel = Number(snap.shadowPrice) > 0 ? '$' + Math.round(Number(snap.shadowPrice)).toLocaleString('en-US') : 'N/A';

    c.fillStyle = '#080c14';
    c.fillRect(0, 0, 1200, 675);
    c.strokeStyle = '#22324d';
    c.lineWidth = 3;
    c.strokeRect(12, 12, 1176, 651);
    c.fillStyle = '#38bdf8';
    c.font = 'bold 26px ui-monospace, Menlo, monospace';
    c.fillText('COPATEL v4.0 · CRYPTOGRAPHIC PROOF CARD', 36, 56);

    if (ps.wireCount > 0) {
      c.fillStyle = 'rgba(34, 197, 94, 0.22)';
      c.fillRect(920, 28, 240, 34);
      c.strokeStyle = '#22c55e';
      c.lineWidth = 1.5;
      c.strokeRect(920, 28, 240, 34);
      c.fillStyle = '#22c55e';
      c.font = 'bold 15px ui-monospace, Menlo, monospace';
      c.fillText('WIRE ATTESTED (' + ps.wireCount + ')', 942, 50);
    }

    c.fillStyle = '#22c55e';
    c.font = 'bold 17px ui-monospace, Menlo, monospace';
    c.fillText(ps.fpText + ' · Verified EV $' + Math.round(snap.verifiedEV || 0).toLocaleString('en-US') + ' · λ_t ' + lambdaLabel + ' · ' + String(ps.total) + ' Proofs', 36, 92);

    c.save();
    c.translate(36, 116);
    window.CopatelColony.renderFrame(c, 560, 430, window.performance.now());
    c.restore();
    c.save();
    c.translate(616, 116);
    window.CopatelGraph.renderFrame(c, 548, 430, window.performance.now());
    c.restore();

    c.fillStyle = '#38bdf8';
    c.font = 'bold 14px ui-monospace, Menlo, monospace';
    c.fillText('Merkle Root: ' + (ps.latestRoot ? ps.latestRoot.slice(0, 32) + '…' : 'unsealed'), 36, 594);
    c.fillStyle = '#8ea2c2';
    c.font = '14px ui-monospace, Menlo, monospace';
    c.fillText('Verify offline (<10 ms): copatel verify-bundle --bundle ' + (snap.projectSlug || 'demo') + '-proofs.json', 36, 628);

    off.toBlob(function (blob) {
      if (blob) {
        downloadBlob(blob, 'copatel-proof-card.png');
        setText('export-status', 'Downloaded 1200x675 PNG Proof Card (copatel-proof-card.png).');
      }
    }, 'image/png');
  }

  function toggleRecordWebM() {
    var btn = byID('btn-record-webm');
    if (appState.recorder && appState.recorder.state === 'recording') {
      appState.recorder.stop();
      return;
    }
    if (typeof window.MediaRecorder !== 'function') {
      setText('export-status', 'MediaRecorder API is unavailable in this browser.');
      return;
    }
    var off = document.createElement('canvas');
    off.width = 1280;
    off.height = 720;
    var c = off.getContext('2d');
    var running = true;

    function drawComposite(now) {
      if (!running) return;
      var snap = appState.snapshot || window.CopatelColony.createDemoSnapshot();
      c.fillStyle = '#080c14';
      c.fillRect(0, 0, 1280, 720);
      c.fillStyle = '#38bdf8';
      c.font = 'bold 22px ui-monospace, Menlo, monospace';
      c.fillText('COPATEL v4.0 SWARM CINEMA · ' + String(snap.regime || 'thompson_whittle').toUpperCase(), 24, 40);
      c.fillStyle = '#22c55e';
      c.font = 'bold 16px ui-monospace, Menlo, monospace';
      c.fillText('EV $' + Math.round(snap.verifiedEV || 0).toLocaleString('en-US') + ' · Cost $' + (Number(snap.costUSD) || 0).toFixed(2) + ' · ' + String((snap.proofs || []).length) + ' Proofs', 760, 40);
      c.save();
      c.translate(20, 62);
      window.CopatelColony.renderFrame(c, 640, 610, now);
      c.restore();
      c.save();
      c.translate(676, 62);
      window.CopatelGraph.renderFrame(c, 584, 610, now);
      c.restore();
      window.requestAnimationFrame(drawComposite);
    }
    window.requestAnimationFrame(drawComposite);

    var chunks = [];
    var mime = window.MediaRecorder.isTypeSupported('video/webm;codecs=vp9') ? 'video/webm;codecs=vp9' : 'video/webm';
    var rec = new window.MediaRecorder(off.captureStream(30), { mimeType: mime });
    appState.recorder = rec;
    rec.ondataavailable = function (ev) { if (ev.data && ev.data.size > 0) chunks.push(ev.data); };
    rec.onstop = function () {
      running = false;
      if (appState.recordTimer) { window.clearTimeout(appState.recordTimer); appState.recordTimer = 0; }
      if (btn) { btn.textContent = 'Record 15s WebM'; btn.classList.remove('btn-recording'); }
      downloadBlob(new window.Blob(chunks, { type: 'video/webm' }), 'copatel-swarm-cinema.webm');
      setText('export-status', 'Saved 720p WebM Cinema clip (copatel-swarm-cinema.webm).');
    };
    rec.start(250);
    if (btn) { btn.textContent = 'Recording (Stop)'; btn.classList.add('btn-recording'); }
    setText('export-status', 'Recording 15s 720p WebM Cinema clip...');
    appState.recordTimer = window.setTimeout(function () {
      if (rec.state === 'recording') rec.stop();
    }, 15000);
  }

  function exportProofBundle(redact) {
    var slug = appState.projectSlug;
    if (!appState.token || !slug || slug === 'demo-arena' || slug === 'no-project') {
      setText('export-status', 'Connect with a Bearer token and load a live project before exporting cpr2 bundles.');
      return;
    }
    window.fetch('/api/v1/projects/' + encodeURIComponent(slug) + '/proofs/export', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ redact: Boolean(redact) })
    })
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
      })
      .then(function (bundle) {
        var blob = new window.Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
        downloadBlob(blob, slug + (redact ? '-redacted-proofs.json' : '-proofs.json'));
        setText('export-status', 'Exported ' + (redact ? 'redacted' : 'full') + ' cpr2 proof bundle for ' + slug + '.');
      })
      .catch(function (err) { setText('export-status', 'Proof export failed: ' + err.message); });
  }

  function boot() {
    var ctrl = window.CopatelControls;
    window.CopatelColony.init();
    window.CopatelColony.setOnSelectProof(function (rec) {
      if (ctrl) ctrl.inspectProofReceipt(rec, appState.snapshot);
    });
    window.CopatelGraph.init(function (node, lineageIDs) {
      if (ctrl) ctrl.inspectGraphNode(node, lineageIDs, appState.snapshot);
    });

    var keyInfo = readHashKey();
    var keyInput = byID('admin-key-input');
    if (keyInfo.token && keyInput) {
      keyInput.value = keyInfo.token;
      appState.token = keyInfo.token;
    }
    renderAll(window.CopatelColony.createDemoSnapshot());
    if (ctrl) ctrl.renderProviderGauges({}, null);

    if (keyInfo.fromHash && appState.token) {
      startSSEStream();
    }

    byID('btn-connect').addEventListener('click', function () {
      appState.token = (keyInput && keyInput.value.trim()) || '';
      if (appState.token) { try { window.sessionStorage.setItem(STORAGE_KEY, appState.token); } catch (_) {} }
      startSSEStream();
    });
    byID('btn-mode-toggle').addEventListener('click', function () {
      var btn = byID('btn-mode-toggle');
      if (appState.mode === 'demo') {
        appState.token = (keyInput && keyInput.value.trim()) || appState.token;
        if (btn) btn.textContent = 'Switch to Demo';
        startSSEStream();
      } else {
        stopLiveStream();
        if (ctrl) ctrl.exitReplay();
        appState.mode = 'demo';
        if (btn) btn.textContent = 'Switch to Live';
        setStatusPill('DEMO SANDBOX', 'status-demo');
        renderAll(window.CopatelColony.createDemoSnapshot());
      }
    });
    byID('theme-select').addEventListener('change', function (evt) {
      document.documentElement.setAttribute('data-theme', evt.target.value);
    });
    byID('btn-clear-lineage').addEventListener('click', function () { window.CopatelGraph.clearFocus(); });
    byID('btn-close-inspector').addEventListener('click', function () {
      var d = byID('inspector-drawer');
      if (d) d.classList.add('hidden');
    });
    byID('btn-load-project').addEventListener('click', function () {
      var inp = byID('project-slug-input');
      if (inp && inp.value.trim()) { appState.projectSlug = inp.value.trim(); refreshLive(true); }
    });
    byID('btn-save-operator').addEventListener('click', function () {
      var inp = byID('operator-name');
      var name = inp ? inp.value.trim() : '';
      if (!name || !appState.token) return;
      window.fetch('/api/v1/swarm/profile', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ operator_name: name })
      }).then(function () { refreshLive(false); }).catch(function () {});
    });
    byID('btn-refresh-config').addEventListener('click', function () {
      if (ctrl) ctrl.refreshConfig(authHeaders, Boolean(appState.token));
    });
    byID('btn-save-config').addEventListener('click', function () {
      if (ctrl) ctrl.saveConfig(authHeaders, Boolean(appState.token));
    });
    byID('btn-save-caps').addEventListener('click', function () {
      if (ctrl) ctrl.saveConfig(authHeaders, Boolean(appState.token));
    });
    byID('btn-emergency-stop').addEventListener('click', function () {
      if (ctrl) ctrl.saveConfig(authHeaders, Boolean(appState.token), !ctrl.isEmergencyStop());
    });
    byID('btn-emergency-toggle').addEventListener('click', function () {
      if (ctrl) ctrl.saveConfig(authHeaders, Boolean(appState.token), !ctrl.isEmergencyStop());
    });
    byID('btn-replay-load').addEventListener('click', function () {
      if (ctrl) ctrl.loadTimeline(appState.mode, appState.projectSlug, authHeaders, Boolean(appState.token), appState.snapshot, false);
    });
    byID('btn-replay-play').addEventListener('click', function () {
      if (ctrl) ctrl.toggleReplayPlay(appState.mode, appState.projectSlug, authHeaders, Boolean(appState.token), appState.snapshot);
    });
    byID('btn-replay-prev').addEventListener('click', function () {
      if (ctrl) { ctrl.stopReplayTimer(); ctrl.applyReplayFrame(ctrl.replayIndex() - 1, appState.snapshot); }
    });
    byID('btn-replay-next').addEventListener('click', function () {
      if (ctrl) { ctrl.stopReplayTimer(); ctrl.applyReplayFrame(ctrl.replayIndex() + 1, appState.snapshot); }
    });
    byID('btn-replay-speed').addEventListener('click', function () {
      if (ctrl) ctrl.cycleSpeed();
    });
    byID('btn-replay-live').addEventListener('click', function () {
      if (ctrl) ctrl.exitReplay();
      if (appState.snapshot) renderAll(appState.snapshot);
    });
    byID('replay-scrubber').addEventListener('input', function (evt) {
      if (ctrl) { ctrl.stopReplayTimer(); ctrl.applyReplayFrame(parseInt(evt.target.value, 10) || 0, appState.snapshot); }
    });
    byID('btn-record-webm').addEventListener('click', toggleRecordWebM);
    byID('btn-export-png').addEventListener('click', exportProofCardPNG);
    byID('btn-refresh-proofs').addEventListener('click', function () { refreshProofs(appState.projectSlug); });
    byID('btn-export-bundle-full').addEventListener('click', function () { exportProofBundle(false); });
    byID('btn-export-bundle-redacted').addEventListener('click', function () { exportProofBundle(true); });
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
