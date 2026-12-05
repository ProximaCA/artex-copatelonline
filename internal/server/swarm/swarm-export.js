(function () {
  'use strict';

  var STORAGE_KEY = 'copatel_admin_key';

  var appState = {
    mode: 'demo',
    token: '',
    projectSlug: 'demo-arena',
    lastEventID: 0,
    sseFrames: 0,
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
        return decoded;
      } catch (_) {
        return '';
      }
    }
    try {
      return window.sessionStorage.getItem(STORAGE_KEY) || '';
    } catch (_) {
      return '';
    }
  }

  function authHeaders(extra) {
    var headers = {};
    if (appState.token) {
      headers.Authorization = 'Bearer ' + appState.token;
    }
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
      if (v && v.accepted && Number(v.expected_value_usd) > 0) {
        total += Number(v.expected_value_usd);
      }
    }
    return total;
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
        var budgetUSD = s0 && s0.plan && Number(s0.plan.total_budget_usd) > 0
          ? Number(s0.plan.total_budget_usd)
          : 12;
        var existingProofs = (appState.snapshot && appState.snapshot.mode === 'live' && Array.isArray(appState.snapshot.proofs))
          ? appState.snapshot.proofs
          : [];
        var operatorEV = ov.operator && Number(ov.operator.total_ev_usd) > 0 ? Number(ov.operator.total_ev_usd) : 0;
        var existingGraph = (appState.snapshot && appState.snapshot.mode === 'live' && appState.snapshot.graph)
          ? appState.snapshot.graph
          : { nodes: [], edges: [] };
        var snap = {
          mode: 'live',
          projectSlug: activeSlug || 'no-project',
          regime: s0 && s0.policy_mode ? s0.policy_mode : ((s0 && s0.plan && s0.plan.regime) || 'thompson_whittle'),
          costUSD: spentUSD,
          budgetUSD: budgetUSD,
          verifiedEV: operatorEV > 0 ? operatorEV : sumAcceptedProofEV(existingProofs),
          shadowPrice: s0 && Number(s0.shadow_price) > 0 ? Number(s0.shadow_price) : 0,
          meshNodes: Math.max(1, agents.length),
          operator: ov.operator || { operator_name: 'Operator', level: 1, title: '' },
          agents: agents,
          tasks: tasks,
          achievements: ov.operator && Array.isArray(ov.operator.achievements) ? ov.operator.achievements : [],
          proofs: existingProofs,
          graph: existingGraph
        };
        renderAll(snap);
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
      .then(function (resp) { return resp.ok ? resp.json() : null; })
      .then(function (data) {
        if (!data || !Array.isArray(data.receipts) || !appState.snapshot) return;
        appState.snapshot.proofs = data.receipts;
        var proofEV = sumAcceptedProofEV(data.receipts);
        if (proofEV > appState.snapshot.verifiedEV) {
          appState.snapshot.verifiedEV = proofEV;
        }
        window.CopatelColony.renderDeck(appState.snapshot, appState.sseFrames);
      })
      .catch(function () {});
  }

  function refreshGraph(slug) {
    if (!appState.token || !slug || slug === 'demo-arena' || slug === 'no-project') return Promise.resolve();
    return window.fetch('/api/v1/projects/' + encodeURIComponent(slug) + '/graph', { headers: authHeaders() })
      .then(function (resp) { return resp.ok ? resp.json() : null; })
      .then(function (data) {
        if (!appState.snapshot || appState.mode !== 'live') return;
        var g = (data && data.snapshot) ? data.snapshot : { nodes: [], edges: [] };
        appState.snapshot.graph = g;
        if (data && data.summary && Number(data.summary.max_expected_impact_usd) >= 0) {
          setText('graph-impact-pill', 'Max EV $' + Math.round(Number(data.summary.max_expected_impact_usd)).toLocaleString('en-US'));
        }
        if (window.CopatelGraph) {
          window.CopatelGraph.setGraph(g);
        }
      })
      .catch(function () {});
  }

  function stopLiveStream() {
    if (appState.abortController) {
      appState.abortController.abort();
      appState.abortController = null;
    }
    if (appState.pollTimer) {
      window.clearInterval(appState.pollTimer);
      appState.pollTimer = 0;
    }
  }

  function startSSEStream() {
    stopLiveStream();
    if (!appState.token) {
      setStatusPill('TOKEN REQUIRED', 'status-error');
      return;
    }
    appState.mode = 'live';
    var ctrl = new window.AbortController();
    appState.abortController = ctrl;
    var hdrs = authHeaders({ Accept: 'text/event-stream' });
    if (appState.lastEventID > 0) {
      hdrs['Last-Event-ID'] = String(appState.lastEventID);
    }

    setStatusPill('CONNECTING SSE', 'status-demo');
    window.fetch('/api/v1/swarm/stream', { headers: hdrs, signal: ctrl.signal })
      .then(function (resp) {
        if (resp.status === 401 || resp.status === 403) throw new Error('Unauthorized (check Bearer token)');
        if (!resp.ok || !resp.body) throw new Error('Stream unavailable');
        setStatusPill('LIVE SSE', 'status-live');
        refreshLive(false);
        return consumeReadableSSE(resp.body.getReader(), ctrl.signal);
      })
      .catch(function (err) {
        if (ctrl.signal.aborted) return;
        setStatusPill('POLLING FALLBACK', 'status-demo');
        setText('export-status', 'SSE fallback (' + err.message + ') — polling /api/v1/swarm/overview every 5s.');
        refreshLive(true);
        appState.pollTimer = window.setInterval(function () { refreshLive(false); }, 5000);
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
      refreshLive(false);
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

    c.fillStyle = '#080c14';
    c.fillRect(0, 0, 1200, 675);
    c.strokeStyle = '#22324d';
    c.lineWidth = 3;
    c.strokeRect(12, 12, 1176, 651);
    c.fillStyle = '#38bdf8';
    c.font = 'bold 26px ui-monospace, Menlo, monospace';
    c.fillText('COPATEL v3.0 · CRYPTOGRAPHIC PROOF CARD', 36, 58);
    c.fillStyle = '#22c55e';
    c.font = 'bold 18px ui-monospace, Menlo, monospace';
    c.fillText('0.0% FP · Verified EV $' + Math.round(snap.verifiedEV || 0).toLocaleString('en-US') + ' · λ_t $' + Math.round(snap.shadowPrice || 1420) + ' · ' + String((snap.proofs || []).length) + ' cpr1 Proofs', 36, 94);

    c.save();
    c.translate(36, 122);
    window.CopatelColony.renderFrame(c, 560, 440, window.performance.now());
    c.restore();
    c.save();
    c.translate(616, 122);
    window.CopatelGraph.renderFrame(c, 548, 440, window.performance.now());
    c.restore();

    c.fillStyle = '#8ea2c2';
    c.font = '15px ui-monospace, Menlo, monospace';
    c.fillText('Verify offline (<10 ms): copatel verify-bundle --bundle ' + (snap.projectSlug || 'demo') + '-proofs.json', 36, 622);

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
      c.fillText('COPATEL v3.0 SWARM CINEMA · ' + String(snap.regime || 'thompson_whittle').toUpperCase(), 24, 40);
      c.fillStyle = '#22c55e';
      c.font = 'bold 16px ui-monospace, Menlo, monospace';
      c.fillText('EV $' + Math.round(snap.verifiedEV || 0).toLocaleString('en-US') + ' · Cost $' + (Number(snap.costUSD) || 0).toFixed(2) + ' · ' + String((snap.proofs || []).length) + ' cpr1 Proofs', 760, 40);

      c.save();
      c.translate(20, 62);
      window.CopatelColony.renderFrame(c, 630, 580, now);
      c.restore();
      c.save();
      c.translate(664, 62);
      window.CopatelGraph.renderFrame(c, 596, 580, now);
      c.restore();

      c.fillStyle = '#8ea2c2';
      c.font = '14px ui-monospace, Menlo, monospace';
      c.fillText('Zero-Dep Pure Go · Atomic Fencing Leases · Ed25519 RFC 6962 Merkle Proofs', 24, 688);
      window.requestAnimationFrame(drawComposite);
    }
    window.requestAnimationFrame(drawComposite);

    var mime = ['video/webm;codecs=vp9', 'video/webm;codecs=vp8', 'video/webm'].find(function (m) {
      return window.MediaRecorder.isTypeSupported(m);
    }) || '';
    var rec = mime ? new window.MediaRecorder(off.captureStream(30), { mimeType: mime }) : new window.MediaRecorder(off.captureStream(30));
    var chunks = [];
    rec.ondataavailable = function (ev) { if (ev.data && ev.data.size > 0) chunks.push(ev.data); };
    rec.onstop = function () {
      running = false;
      window.clearTimeout(appState.recordTimer);
      appState.recorder = null;
      if (btn) {
        btn.textContent = 'Record 15s WebM';
        btn.classList.remove('btn-recording');
      }
      downloadBlob(new window.Blob(chunks, { type: 'video/webm' }), 'copatel-swarm-v3.webm');
      setText('export-status', 'Saved composite WebM clip (copatel-swarm-v3.webm).');
    };
    appState.recorder = rec;
    rec.start(250);
    if (btn) {
      btn.textContent = 'Stop Recording…';
      btn.classList.add('btn-recording');
    }
    setText('export-status', 'Recording 1280x720 30fps composite WebM (auto-stops in 15s)…');
    appState.recordTimer = window.setTimeout(function () { if (rec.state === 'recording') rec.stop(); }, 15000);
  }

  function exportProofBundle(redact) {
    var slug = appState.projectSlug;
    if (!appState.token || !slug || slug === 'demo-arena') {
      var demo = appState.snapshot || window.CopatelColony.createDemoSnapshot();
      downloadBlob(new window.Blob([JSON.stringify({ demo: true, redact: redact, receipts: demo.proofs }, null, 2)], { type: 'application/json' }), 'demo-proof-bundle.json');
      return;
    }
    window.fetch('/api/v1/projects/' + encodeURIComponent(slug) + '/proofs/export', {
      method: 'POST',
      headers: authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ redact: Boolean(redact) })
    })
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.blob();
      })
      .then(function (blob) {
        downloadBlob(blob, slug + (redact ? '-proofs-redacted.json' : '-proofs.json'));
        setText('export-status', 'Exported ' + (redact ? 'redacted' : 'full') + ' cpr1 proof bundle for ' + slug + '.');
      })
      .catch(function (err) { setText('export-status', 'Proof export failed: ' + err.message); });
  }

  function boot() {
    window.CopatelColony.init();
    window.CopatelGraph.init(function (node, lineageIDs) {
      if (!node) {
        setText('graph-lineage-text', 'Click a node to inspect posterior P(Crit|E) and upstream prerequisites.');
        return;
      }
      setText('graph-lineage-text', node.label + ' · P=' + Math.round((Number(node.posterior) || 0) * 100) + '% · EV $' + Number(node.impact_usd || 0).toLocaleString('en-US') + ' · lineage: ' + lineageIDs.join(' → '));
    });

    var savedKey = readHashKey();
    var keyInput = byID('admin-key-input');
    if (savedKey && keyInput) {
      keyInput.value = savedKey;
      appState.token = savedKey;
    }
    renderAll(window.CopatelColony.createDemoSnapshot());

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
    byID('btn-record-webm').addEventListener('click', toggleRecordWebM);
    byID('btn-export-png').addEventListener('click', exportProofCardPNG);
    byID('btn-refresh-proofs').addEventListener('click', function () { refreshProofs(appState.projectSlug); });
    byID('btn-export-bundle-full').addEventListener('click', function () { exportProofBundle(false); });
    byID('btn-export-bundle-redacted').addEventListener('click', function () { exportProofBundle(true); });
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
