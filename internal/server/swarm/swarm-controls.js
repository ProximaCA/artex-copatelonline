(function () {
  'use strict';

  var ROLE_KEYS = ['scout', 'forager', 'alchemist', 'critic', 'wave1', 'wave2', 'default'];
  var PROVIDER_KEYS = ['anthropic', 'openai', 'google', 'deepseek', 'xai', 'local', 'global'];
  var SPEEDS = [1, 2, 4, 8];

  var ctrlState = {
    configLoaded: false,
    runtimeConfig: { role_models: {}, provider_hourly_caps: {}, emergency_stop: false },
    providerSpend: null,
    replay: {
      active: false,
      playing: false,
      speedIdx: 0,
      index: 0,
      timer: 0,
      events: []
    }
  };

  function byID(id) { return document.getElementById(id); }

  function setText(id, val) {
    var el = byID(id);
    if (el) el.textContent = String(val == null ? '' : val);
  }

  function mkEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = String(text);
    return node;
  }

  function updateEmergencyButtons(active) {
    var topBtn = byID('btn-emergency-stop');
    var panelBtn = byID('btn-emergency-toggle');
    if (topBtn) {
      topBtn.textContent = active ? 'E-STOP: ENGAGED' : 'E-STOP: OFF';
      topBtn.className = active ? 'btn btn-estop btn-estop-active' : 'btn btn-estop';
    }
    if (panelBtn) {
      panelBtn.textContent = active ? 'Resume Swarm' : 'Engage E-STOP';
      panelBtn.className = active ? 'btn btn-estop btn-sm btn-estop-active' : 'btn btn-estop btn-sm';
    }
  }

  function renderProviderGauges(caps, spend) {
    var wrap = byID('provider-gauges');
    if (!wrap) return;
    var byProv = {};
    if (spend && Array.isArray(spend.providers)) {
      for (var i = 0; i < spend.providers.length; i++) {
        byProv[spend.providers[i].provider] = spend.providers[i];
      }
    }
    var globalSpent = spend ? Number(spend.global_spent_usd || 0) : 0;
    var globalCap = Number((caps && caps.global) || (spend && spend.global_cap_usd) || 0);
    setText('stopcock-global-meta', 'Rolling 60m spend · $' + globalSpent.toFixed(2) + ' / ' + (globalCap > 0 ? '$' + globalCap.toFixed(2) + '/hr' : 'unlimited'));

    wrap.replaceChildren();
    for (var p = 0; p < PROVIDER_KEYS.length; p++) {
      var pk = PROVIDER_KEYS[p];
      var st = byProv[pk] || { hourly_spent_usd: pk === 'global' ? globalSpent : 0, hourly_cap_usd: Number((caps && caps[pk]) || 0) };
      var spent = Number(st.hourly_spent_usd) || 0;
      var cap = Number((caps && caps[pk] != null) ? caps[pk] : st.hourly_cap_usd) || 0;
      var pct = cap > 0 ? Math.min(100, (spent / cap) * 100) : 0;

      var row = mkEl('div', 'gauge-row');
      row.appendChild(mkEl('span', 'gauge-name', pk));

      var mid = mkEl('div', 'gauge-mid');
      var meta = mkEl('div', 'gauge-meta');
      meta.appendChild(mkEl('span', '', '$' + spent.toFixed(2) + '/hr'));
      meta.appendChild(mkEl('span', '', cap > 0 ? Math.round(pct) + '% of $' + cap.toFixed(2) : 'unlimited'));
      var bar = mkEl('div', 'gauge-bar');
      var fillClass = 'gauge-fill' + (pct >= 90 ? ' gauge-fill-hot' : (pct >= 70 ? ' gauge-fill-warn' : ''));
      var fill = mkEl('div', fillClass);
      fill.style.width = String(pct.toFixed(1)) + '%';
      bar.appendChild(fill);
      mid.appendChild(meta);
      mid.appendChild(bar);
      row.appendChild(mid);

      var capInp = mkEl('input', 'input-field input-cap');
      capInp.type = 'number';
      capInp.min = '0';
      capInp.step = '0.5';
      capInp.id = 'cap-' + pk;
      capInp.placeholder = '$/hr';
      capInp.value = cap > 0 ? String(cap) : '';
      row.appendChild(capInp);
      wrap.appendChild(row);
    }
  }

  function hasValidWireWitness(rec) {
    return Boolean(rec && window.CopatelColony && window.CopatelColony.isValidProxyWireWitness && window.CopatelColony.isValidProxyWireWitness(rec.wire_witness));
  }

  function applyConfigState(cfg, spend) {
    ctrlState.configLoaded = true;
    ctrlState.runtimeConfig = cfg || { role_models: {}, provider_hourly_caps: {}, emergency_stop: false };
    ctrlState.providerSpend = spend || null;
    var roles = ctrlState.runtimeConfig.role_models || {};
    for (var i = 0; i < ROLE_KEYS.length; i++) {
      var rk = ROLE_KEYS[i];
      var inp = byID('role-' + rk);
      if (inp && document.activeElement !== inp) inp.value = roles[rk] || '';
    }
    updateEmergencyButtons(Boolean(ctrlState.runtimeConfig.emergency_stop));
    renderProviderGauges(ctrlState.runtimeConfig.provider_hourly_caps || {}, spend);
  }

  function refreshConfig(authHeadersFn, hasToken) {
    if (!hasToken) {
      renderProviderGauges(ctrlState.runtimeConfig.provider_hourly_caps || {}, null);
      return Promise.resolve();
    }
    return window.fetch('/api/v1/swarm/config', { headers: authHeadersFn() })
      .then(function (resp) { return resp.ok ? resp.json() : null; })
      .then(function (data) {
        if (!data || !data.config) return;
        applyConfigState(data.config, data.spend);
        setText('config-save-status', 'Synced live config (' + (data.config.updated_utc || 'defaults') + ')');
      })
      .catch(function () {});
  }

  function saveConfig(authHeadersFn, hasToken, emergencyOverride) {
    if (!hasToken) {
      setText('config-save-status', 'Enter Bearer Admin Token and connect first.');
      return;
    }
    var estop = typeof emergencyOverride === 'boolean' ? emergencyOverride : Boolean(ctrlState.runtimeConfig.emergency_stop);
    var bodyObj;
    if (typeof emergencyOverride === 'boolean') {
      // E-STOP toggle sends an emergency-stop-only update so unloaded config or unedited keys (e.g. guard) are never wiped.
      bodyObj = { emergency_stop: estop };
    } else {
      var roleModels = {};
      var savedRoles = (ctrlState.runtimeConfig && ctrlState.runtimeConfig.role_models) || {};
      Object.keys(savedRoles).forEach(function (k) {
        if (savedRoles[k]) roleModels[k] = savedRoles[k];
      });
      for (var i = 0; i < ROLE_KEYS.length; i++) {
        var rk = ROLE_KEYS[i];
        var inp = byID('role-' + rk);
        if (!inp) continue;
        if (inp.value.trim()) roleModels[rk] = inp.value.trim();
        else delete roleModels[rk];
      }
      var caps = {};
      var savedCaps = (ctrlState.runtimeConfig && ctrlState.runtimeConfig.provider_hourly_caps) || {};
      Object.keys(savedCaps).forEach(function (k) {
        if (typeof savedCaps[k] === 'number' && isFinite(savedCaps[k]) && savedCaps[k] >= 0) caps[k] = savedCaps[k];
      });
      for (var p = 0; p < PROVIDER_KEYS.length; p++) {
        var pk = PROVIDER_KEYS[p];
        var cinp = byID('cap-' + pk);
        if (!cinp) continue;
        if (cinp.value.trim() !== '') {
          var val = Number(cinp.value);
          if (!isFinite(val) || val < 0) {
            setText('config-save-status', 'Invalid negative cap for ' + pk);
            return;
          }
          caps[pk] = val;
        } else {
          delete caps[pk];
        }
      }
      bodyObj = { role_models: roleModels, provider_hourly_caps: caps, emergency_stop: estop };
    }
    window.fetch('/api/v1/swarm/config', {
      method: 'PUT',
      headers: authHeadersFn({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(bodyObj)
    })
      .then(function (resp) {
        if (!resp.ok) throw new Error('HTTP ' + resp.status);
        return resp.json();
      })
      .then(function (data) {
        applyConfigState(data.config, data.spend);
        setText('config-save-status', estop ? 'EMERGENCY STOP ENGAGED (persisted).' : 'Saved runtime config atomically.');
      })
      .catch(function (err) {
        setText('config-save-status', 'Save failed: ' + err.message);
      });
  }

  function openInspector(title, subtitle, badgeText, badgeClass, kvPairs, preText) {
    var drawer = byID('inspector-drawer');
    if (!drawer) return;
    drawer.classList.remove('hidden');
    setText('inspector-title', title);
    setText('inspector-subtitle', subtitle);
    var b = byID('inspector-badge');
    if (b) {
      b.textContent = badgeText;
      b.className = 'badge ' + (badgeClass || 'badge-emerald');
    }
    var grid = byID('inspector-metrics');
    if (grid) {
      grid.replaceChildren();
      for (var i = 0; i < kvPairs.length; i++) {
        var box = mkEl('div', 'inspector-kv');
        box.appendChild(mkEl('div', 'inspector-k', kvPairs[i][0]));
        box.appendChild(mkEl('div', 'inspector-v', kvPairs[i][1]));
        grid.appendChild(box);
      }
    }
    setText('inspector-evidence', preText || '');
  }

  function inspectGraphNode(node, lineageIDs, snap) {
    if (!node) {
      setText('graph-lineage-text', 'Click a node to open the VoI & Proof Inspector Drawer.');
      return;
    }
    var cur = snap || window.CopatelColony.createDemoSnapshot();
    var lambda = Number(cur.shadowPrice) || 0;
    var prior = typeof node.prior === 'number' ? node.prior : 0.25;
    var post = Number(node.posterior) || 0;
    var impact = Number(node.impact_usd) || 0;
    var cost = Number(node.probe_cost_usd) || 0.40;
    var deltaEV = Math.max(0, post - prior) * impact;
    var netVoI = deltaEV - lambda * cost;
    var slug = cur.projectSlug || 'demo-arena';

    setText('graph-lineage-text', node.label + ' · P=' + Math.round(post * 100) + '% · EV $' + impact.toLocaleString('en-US') + ' · lineage: ' + lineageIDs.join(' -> '));
    openInspector(
      'Node: ' + (node.label || node.id),
      'Lineage: ' + lineageIDs.join(' -> '),
      node.verified ? 'VERIFIED cpr2' : (node.top_voi ? 'TOP VoI PROBE' : 'CANDIDATE'),
      node.verified ? 'badge-emerald' : 'badge-amber',
      [
        ['Prior -> Posterior', Math.round(prior * 100) + '% -> ' + Math.round(post * 100) + '%'],
        ['Impact USD', '$' + impact.toLocaleString('en-US')],
        ['VoI = E[dEV] - l_t*c', '$' + Math.round(netVoI).toLocaleString('en-US')],
        ['Receipt Hash', node.receipt_hash ? String(node.receipt_hash).slice(0, 18) + '…' : 'unsealed']
      ],
      'VoI Breakdown: dEV=$' + Math.round(deltaEV) + ' | lambda_t=' + (lambda > 0 ? '$' + Math.round(lambda) : 'N/A') + ' | c(p)=$' + cost.toFixed(2) + '\nVerify offline: copatel verify-bundle --bundle ' + slug + '-proofs.json'
    );
  }

  function inspectProofReceipt(rec, snap) {
    if (!rec) return;
    var cur = snap || window.CopatelColony.createDemoSnapshot();
    var v = rec.verdict || {};
    var validWire = hasValidWireWitness(rec);
    var wire = validWire ? rec.wire_witness : null;
    var lines = [];
    if (Array.isArray(rec.evidence_chunks)) {
      for (var i = 0; i < rec.evidence_chunks.length; i++) {
        var ch = rec.evidence_chunks[i];
        lines.push('[' + String(ch.kind || 'chunk').toUpperCase() + '] ' + String(ch.text || ch.preview || '').slice(0, 220));
      }
    }
    lines.push('Verify offline (<10 ms): copatel verify-bundle --bundle ' + (cur.projectSlug || 'demo') + '-proofs.json');
    openInspector(
      (wire ? 'cpr2 Wire Receipt #' : 'cpr1 Receipt #') + String(rec.seq || '?'),
      rec.endpoint || v.resolved_asset_tier || 'Sealed proof',
      wire ? 'WIRE ATTESTED' : (v.accepted ? 'Ed25519 VERIFIED' : 'REJECTED'),
      v.accepted ? 'badge-emerald' : 'badge-amber',
      [
        ['Receipt Hash', String(rec.receipt_hash || '').slice(0, 24) + '…'],
        ['Chain Merkle Root', rec.chain_merkle_root ? String(rec.chain_merkle_root).slice(0, 24) + '…' : 'pending'],
        ['Expected Value', '$' + Math.round(Number(v.expected_value_usd) || 0).toLocaleString('en-US')],
        ['Capture Source', wire ? (wire.capture_source + ' (' + (wire.capture_id || 'wire') + ')') : 'self-reported']
      ],
      lines.join('\n')
    );
  }

  function buildDemoTimeline(snap) {
    var evs = [];
    var tasks = snap.tasks || [];
    var proofs = snap.proofs || [];
    var cumCost = 0;
    var cumEV = 0;
    for (var i = 0; i < tasks.length; i++) {
      cumCost += 0.35;
      evs.push({
        seq: evs.length + 1,
        kind: 'task.' + (tasks[i].column || 'todo'),
        title: tasks[i].title,
        zone: tasks[i].column === 'done' ? 'vault' : 'bandit',
        cumulative_cost_usd: Number(cumCost.toFixed(2)),
        cumulative_ev_usd: cumEV
      });
    }
    for (var p = 0; p < proofs.length; p++) {
      cumCost += 0.22;
      cumEV += Number((proofs[p].verdict && proofs[p].verdict.expected_value_usd) || 0);
      evs.push({
        seq: evs.length + 1,
        kind: 'proof.sealed',
        title: proofs[p].endpoint || 'cpr2 receipt',
        zone: 'vault',
        receipt_hash: proofs[p].receipt_hash,
        wire_attested: hasValidWireWitness(proofs[p]),
        cumulative_cost_usd: Number(cumCost.toFixed(2)),
        cumulative_ev_usd: cumEV
      });
    }
    return evs;
  }

  function renderReplayTicks() {
    var wrap = byID('replay-ticks');
    if (!wrap) return;
    wrap.replaceChildren();
    var evs = ctrlState.replay.events;
    for (var i = 0; i < evs.length; i++) {
      var cls = 'replay-tick';
      if (evs[i].kind && evs[i].kind.indexOf('proof') === 0) cls += ' replay-tick-proof';
      else if (evs[i].kind && evs[i].kind.indexOf('task') === 0) cls += ' replay-tick-task';
      if (ctrlState.replay.active && i === ctrlState.replay.index) cls += ' replay-tick-active';
      wrap.appendChild(mkEl('span', cls));
    }
  }

  function applyReplayFrame(idx, snap) {
    var evs = ctrlState.replay.events;
    if (!evs.length) return;
    var clamped = Math.max(0, Math.min(evs.length - 1, idx));
    ctrlState.replay.active = true;
    ctrlState.replay.index = clamped;
    var sc = byID('replay-scrubber');
    if (sc) sc.value = String(clamped);

    var cur = evs[clamped];
    setText('replay-cursor-meta', 'REPLAY #' + String(clamped + 1) + '/' + String(evs.length) + ' · ' + cur.kind + ' · ' + cur.title);
    setText('colony-event-ticker', 'REPLAY [' + cur.kind + '] ' + cur.title);
    if (window.CopatelColony) {
      window.CopatelColony.triggerRipple(cur.zone || 'bandit', cur.kind.toUpperCase());
      var pts = [];
      for (var i = 0; i <= clamped; i++) {
        pts.push({ cost: evs[i].cumulative_cost_usd || 0, ev: evs[i].cumulative_ev_usd || 0 });
      }
      window.CopatelColony.renderSparkline(pts, (snap && snap.budgetUSD) || 12, clamped);
    }
    if (cur.node_id && window.CopatelGraph) window.CopatelGraph.focusNode(cur.node_id);
    renderReplayTicks();
  }

  function stopReplayTimer() {
    if (ctrlState.replay.timer) {
      window.clearInterval(ctrlState.replay.timer);
      ctrlState.replay.timer = 0;
    }
    ctrlState.replay.playing = false;
    setText('btn-replay-play', 'Play');
  }

  function loadTimeline(mode, slug, authHeadersFn, hasToken, snap, autoPlay) {
    stopReplayTimer();
    var done = function (evs) {
      ctrlState.replay.events = evs;
      var sc = byID('replay-scrubber');
      if (sc) {
        sc.min = '0';
        sc.max = String(Math.max(0, evs.length - 1));
        sc.value = '0';
      }
      renderReplayTicks();
      if (!evs.length) {
        setText('replay-cursor-meta', 'No recorded timeline events for ' + slug);
        return;
      }
      applyReplayFrame(0, snap);
      if (autoPlay) toggleReplayPlay(mode, slug, authHeadersFn, hasToken, snap);
    };
    if (mode === 'live' && hasToken && slug && slug !== 'demo-arena' && slug !== 'no-project') {
      window.fetch('/api/v1/projects/' + encodeURIComponent(slug) + '/timeline', { headers: authHeadersFn() })
        .then(function (resp) { return resp.ok ? resp.json() : null; })
        .then(function (data) { done((data && Array.isArray(data.events)) ? data.events : []); })
        .catch(function () { done([]); });
      return;
    }
    done(buildDemoTimeline(snap || window.CopatelColony.createDemoSnapshot()));
  }

  function toggleReplayPlay(mode, slug, authHeadersFn, hasToken, snap) {
    if (ctrlState.replay.playing) {
      stopReplayTimer();
      return;
    }
    if (!ctrlState.replay.events.length) {
      loadTimeline(mode, slug, authHeadersFn, hasToken, snap, true);
      return;
    }
    ctrlState.replay.playing = true;
    setText('btn-replay-play', 'Pause');
    var delayMS = Math.max(120, Math.round(900 / SPEEDS[ctrlState.replay.speedIdx]));
    ctrlState.replay.timer = window.setInterval(function () {
      if (ctrlState.replay.index + 1 >= ctrlState.replay.events.length) {
        stopReplayTimer();
        return;
      }
      applyReplayFrame(ctrlState.replay.index + 1, snap);
    }, delayMS);
  }

  function cycleSpeed() {
    ctrlState.replay.speedIdx = (ctrlState.replay.speedIdx + 1) % SPEEDS.length;
    setText('btn-replay-speed', String(SPEEDS[ctrlState.replay.speedIdx]) + 'x');
    if (ctrlState.replay.playing) stopReplayTimer();
  }

  function exitReplay() {
    stopReplayTimer();
    ctrlState.replay.active = false;
    setText('replay-cursor-meta', 'LIVE · following real-time stream');
    renderReplayTicks();
  }

  window.CopatelControls = {
    isEmergencyStop: function () { return Boolean(ctrlState.runtimeConfig.emergency_stop); },
    isReplayActive: function () { return Boolean(ctrlState.replay.active); },
    replayIndex: function () { return ctrlState.replay.index; },
    applyConfigState: applyConfigState,
    renderProviderGauges: renderProviderGauges,
    refreshConfig: refreshConfig,
    saveConfig: saveConfig,
    inspectGraphNode: inspectGraphNode,
    inspectProofReceipt: inspectProofReceipt,
    loadTimeline: loadTimeline,
    toggleReplayPlay: toggleReplayPlay,
    applyReplayFrame: applyReplayFrame,
    stopReplayTimer: stopReplayTimer,
    cycleSpeed: cycleSpeed,
    exitReplay: exitReplay
  };
})();
