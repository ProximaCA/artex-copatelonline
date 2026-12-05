(function () {
  'use strict';

  var ZONES = [
    { id: 'recon', label: 'RECON BAY', x: 0.03, y: 0.12, w: 0.22, h: 0.76, accent: '#38bdf8' },
    { id: 'bandit', label: 'BANDIT ROUTER', x: 0.27, y: 0.12, w: 0.22, h: 0.76, accent: '#f59e0b' },
    { id: 'exploit', label: 'EXPLOIT LAB', x: 0.51, y: 0.12, w: 0.22, h: 0.76, accent: '#f43f5e' },
    { id: 'vault', label: 'PROOF VAULT', x: 0.75, y: 0.12, w: 0.22, h: 0.76, accent: '#22c55e' }
  ];

  var ROLE_COLORS = {
    scout: '#38bdf8',
    breaker: '#f43f5e',
    guard: '#f59e0b',
    verifier: '#22c55e',
    scribe: '#a78bfa',
    commander: '#e2e8f0'
  };

  var state = {
    agents: [],
    ripples: [],
    particles: [],
    camX: 0,
    lastCamX: 0,
    dragging: false,
    demoTick: 0,
    mode: 'demo'
  };

  var canvas = null;
  var ctx = null;
  var rafID = 0;

  function createDemoSnapshot() {
    return {
      mode: 'demo',
      projectSlug: 'demo-arena',
      regime: 'thompson_whittle',
      costUSD: 2.40,
      budgetUSD: 12.00,
      verifiedEV: 19500,
      shadowPrice: 1420,
      meshNodes: 4,
      operator: { operator_name: 'Commander', level: 4, xp: 640, title: 'Swarm Architect' },
      agents: [
        { agent_id: 'scout-01', role: 'scout', level: 4, xp: 420, verified_findings: 2, zone: 'recon', status: 'Scanning /api/public/debug-config' },
        { agent_id: 'guard-02', role: 'guard', level: 5, xp: 580, verified_findings: 3, zone: 'bandit', status: 'Whittle routing L2 BOLA arm' },
        { agent_id: 'breaker-03', role: 'breaker', level: 6, xp: 790, verified_findings: 4, zone: 'exploit', status: 'Chaining token exchange -> payout' },
        { agent_id: 'verifier-04', role: 'verifier', level: 5, xp: 610, verified_findings: 3, zone: 'vault', status: 'Sealing Ed25519 cpr1 receipt' }
      ],
      tasks: [
        { id: 'TSK-101', title: 'Audit /api/public/debug-config leak', status: 'done', priority: 'P1', owner_agent_id: 'scout-01', fence_epoch: 2 },
        { id: 'TSK-102', title: 'Verify /api/v2/invoices/{id} cross-tenant BOLA', status: 'done', priority: 'P0', owner_agent_id: 'guard-02', fence_epoch: 3 },
        { id: 'TSK-103', title: 'Exploit 3-hop payout scope escalation', status: 'in_progress', priority: 'P0', owner_agent_id: 'breaker-03', fence_epoch: 4 },
        { id: 'TSK-104', title: 'Seal Merkle bundle & verify offline', status: 'in_progress', priority: 'P1', owner_agent_id: 'verifier-04', fence_epoch: 2 },
        { id: 'TSK-105', title: 'Evaluate VoI early-stop on exhausted L1', status: 'todo', priority: 'P2', owner_agent_id: '', fence_epoch: 1 }
      ],
      achievements: ['Zero-FP Precision', '3-Hop Kill-Chain', 'cpr1 Merkle Sealer', 'Bandit Explorer', 'Warm Crash Survivor'],
      proofs: [
        { receipt_hash: '8a4f91e0c7b2d4a9103f8e662b1c7a4f', layer: 'L2_BACKEND', verdict: 'CONFIRMED', accepted: true, endpoint: '/api/v2/invoices/1002' },
        { receipt_hash: '3d91c4f2a608e5b17c22d904a8f1e6b3', layer: 'L2_BACKEND', verdict: 'CONFIRMED', accepted: true, endpoint: '/api/v1/tokens/exchange' },
        { receipt_hash: 'f17c2b90e4d81a63b905c14f7e2a8d11', layer: 'L3_INFRA', verdict: 'CONFIRMED', accepted: true, endpoint: '/api/internal/admin/payouts' }
      ],
      graph: {
        nodes: [
          { id: 'n1', label: 'GET /debug-config', layer_idx: 0, x: 0.14, y: 0.30, posterior: 0.94, impact_usd: 500, observed: true, verified: true, receipt_hash: '8a4f91e0c7b2' },
          { id: 'n2', label: 'POST /invoices/{id}', layer_idx: 1, x: 0.38, y: 0.72, posterior: 0.96, impact_usd: 4500, observed: true, verified: true, receipt_hash: '8a4f91e0c7b2' },
          { id: 'n3', label: 'POST /tokens/exchange', layer_idx: 1, x: 0.42, y: 0.28, posterior: 0.89, impact_usd: 3500, observed: true, verified: true, receipt_hash: '3d91c4f2a608' },
          { id: 'n4', label: 'SSRF /webhooks/preview', layer_idx: 2, x: 0.66, y: 0.74, posterior: 0.78, impact_usd: 8000, observed: false, top_voi: true },
          { id: 'n5', label: 'POST /admin/payouts', layer_idx: 3, x: 0.86, y: 0.38, posterior: 0.92, impact_usd: 15000, observed: true, verified: true, receipt_hash: 'f17c2b90e4d8' }
        ],
        hyperedges: [
          { id: 'e1', tail_ids: ['n1'], head_id: 'n3', weight: 0.92 },
          { id: 'e2', tail_ids: ['n2', 'n3'], head_id: 'n5', weight: 0.95 },
          { id: 'e3', tail_ids: ['n2'], head_id: 'n4', weight: 0.76 }
        ]
      }
    };
  }

  function zoneByID(zoneID) {
    for (var i = 0; i < ZONES.length; i++) {
      if (ZONES[i].id === zoneID) {
        return ZONES[i];
      }
    }
    return ZONES[0];
  }

  function zoneForRole(role, index) {
    var r = String(role || '').toLowerCase();
    if (r.indexOf('scout') >= 0) return 'recon';
    if (r.indexOf('guard') >= 0) return 'bandit';
    if (r.indexOf('break') >= 0 || r.indexOf('exploit') >= 0) return 'exploit';
    if (r.indexOf('verif') >= 0 || r.indexOf('scribe') >= 0) return 'vault';
    return ZONES[index % ZONES.length].id;
  }

  function syncAgents(agentList, mode) {
    state.mode = mode || 'demo';
    var existing = {};
    for (var i = 0; i < state.agents.length; i++) {
      existing[state.agents[i].id] = state.agents[i];
    }
    var list = Array.isArray(agentList) && agentList.length > 0 ? agentList : createDemoSnapshot().agents;
    var next = [];
    for (var j = 0; j < list.length; j++) {
      var a = list[j];
      var id = a.agent_id || ('agent-' + (j + 1));
      var zoneID = a.zone || zoneForRole(a.role, j);
      var z = zoneByID(zoneID);
      var tx = z.x + z.w * (0.28 + ((j * 37) % 44) / 100);
      var ty = z.y + z.h * (0.28 + ((j * 29) % 48) / 100);
      var prev = existing[id];
      next.push({
        id: id,
        role: a.role || 'scout',
        level: a.level || 1,
        status: a.status || 'Active',
        zone: zoneID,
        x: prev ? prev.x : tx,
        y: prev ? prev.y : ty,
        tx: tx,
        ty: ty,
        phase: prev ? prev.phase : j * 1.4
      });
    }
    state.agents = next;
  }

  function triggerRipple(zoneID, label, color) {
    var z = zoneByID(zoneID || 'vault');
    state.ripples.push({
      x: z.x + z.w * 0.5,
      y: z.y + z.h * 0.5,
      radius: 8,
      maxRadius: 88,
      alpha: 0.95,
      color: color || z.accent,
      label: String(label || '')
    });
    for (var i = 0; i < 6; i++) {
      var angle = (Math.PI * 2 * i) / 6;
      state.particles.push({
        x: z.x + z.w * 0.5,
        y: z.y + z.h * 0.5,
        vx: Math.cos(angle) * 0.0022,
        vy: Math.sin(angle) * 0.0022,
        life: 1.0,
        color: color || z.accent
      });
    }
  }

  function stepSimulation(now) {
    if (state.mode === 'demo' && now - state.demoTick > 2600) {
      state.demoTick = now;
      if (state.agents.length > 0) {
        var idx = Math.floor((now / 2600) % state.agents.length);
        var ag = state.agents[idx];
        var nextZone = ZONES[(ZONES.indexOf(zoneByID(ag.zone)) + 1) % ZONES.length];
        ag.zone = nextZone.id;
        ag.tx = nextZone.x + nextZone.w * (0.25 + ((idx * 23) % 50) / 100);
        ag.ty = nextZone.y + nextZone.h * (0.28 + ((idx * 31) % 48) / 100);
        if (nextZone.id === 'vault') {
          triggerRipple('vault', 'cpr1 SEALED', '#22c55e');
        }
      }
    }

    for (var i = 0; i < state.agents.length; i++) {
      var a = state.agents[i];
      a.x += (a.tx - a.x) * 0.05;
      a.y += (a.ty - a.y) * 0.05;
    }

    for (var r = state.ripples.length - 1; r >= 0; r--) {
      var rp = state.ripples[r];
      rp.radius += 1.6;
      rp.alpha -= 0.02;
      if (rp.alpha <= 0 || rp.radius >= rp.maxRadius) {
        state.ripples.splice(r, 1);
      }
    }

    for (var p = state.particles.length - 1; p >= 0; p--) {
      var pt = state.particles[p];
      pt.x += pt.vx;
      pt.y += pt.vy;
      pt.life -= 0.025;
      if (pt.life <= 0) {
        state.particles.splice(p, 1);
      }
    }
  }

  function drawPixelBee(c, px, py, color, phase, now, label, level) {
    var bob = Math.sin(now * 0.006 + phase) * 3;
    var wing = Math.sin(now * 0.028 + phase) * 3;
    var x = Math.round(px);
    var y = Math.round(py + bob);

    // Shadow
    c.fillStyle = 'rgba(0, 0, 0, 0.35)';
    c.fillRect(x - 10, Math.round(py + 15), 20, 4);

    // Wings
    c.fillStyle = 'rgba(224, 242, 254, 0.72)';
    c.fillRect(x - 11, y - 10 + Math.round(wing), 7, 5);
    c.fillRect(x + 4, y - 10 - Math.round(wing), 7, 5);

    // Pixel body
    c.fillStyle = color;
    c.fillRect(x - 10, y - 6, 20, 14);
    c.fillStyle = '#090d16';
    c.fillRect(x - 4, y - 6, 3, 14);
    c.fillRect(x + 3, y - 6, 3, 14);

    // Eyes
    c.fillStyle = '#ffffff';
    c.fillRect(x - 8, y - 2, 3, 3);
    c.fillRect(x - 1, y - 2, 3, 3);

    // Label pill
    c.font = '10px ui-monospace, Menlo, monospace';
    c.textAlign = 'center';
    c.fillStyle = '#e6eefb';
    c.fillText(label + ' L' + level, x, y + 26);
  }

  function renderFrame(targetCtx, w, h, now) {
    stepSimulation(now);
    targetCtx.save();

    // Dark tactical grid background
    targetCtx.fillStyle = '#090f1c';
    targetCtx.fillRect(0, 0, w, h);

    var camOffset = state.camX - state.lastCamX;
    state.lastCamX = state.camX * 0.1 + state.lastCamX * 0.9;
    var shiftX = Math.max(-24, Math.min(24, camOffset));

    targetCtx.strokeStyle = 'rgba(56, 189, 248, 0.06)';
    targetCtx.lineWidth = 1;
    for (var gx = 0; gx < w; gx += 24) {
      targetCtx.beginPath();
      targetCtx.moveTo(gx, 0);
      targetCtx.lineTo(gx, h);
      targetCtx.stroke();
    }
    for (var gy = 0; gy < h; gy += 24) {
      targetCtx.beginPath();
      targetCtx.moveTo(0, gy);
      targetCtx.lineTo(w, gy);
      targetCtx.stroke();
    }

    // Pipeline connectors between zones
    targetCtx.strokeStyle = 'rgba(148, 163, 184, 0.25)';
    targetCtx.setLineDash([5, 5]);
    targetCtx.lineWidth = 2;
    targetCtx.beginPath();
    targetCtx.moveTo(w * 0.14 + shiftX, h * 0.5);
    targetCtx.lineTo(w * 0.86 + shiftX, h * 0.5);
    targetCtx.stroke();
    targetCtx.setLineDash([]);

    // Floor zones
    for (var i = 0; i < ZONES.length; i++) {
      var z = ZONES[i];
      var zx = z.x * w + shiftX;
      var zy = z.y * h;
      var zw = z.w * w;
      var zh = z.h * h;

      targetCtx.fillStyle = 'rgba(17, 26, 43, 0.86)';
      targetCtx.fillRect(zx, zy, zw, zh);
      targetCtx.strokeStyle = z.accent;
      targetCtx.lineWidth = 1.5;
      targetCtx.strokeRect(zx, zy, zw, zh);

      targetCtx.fillStyle = z.accent;
      targetCtx.font = 'bold 10px ui-monospace, Menlo, monospace';
      targetCtx.textAlign = 'center';
      targetCtx.fillText(z.label, zx + zw / 2, zy + 18);
    }

    // Particles
    for (var p = 0; p < state.particles.length; p++) {
      var pt = state.particles[p];
      targetCtx.globalAlpha = Math.max(0, pt.life);
      targetCtx.fillStyle = pt.color;
      targetCtx.fillRect(pt.x * w + shiftX - 2, pt.y * h - 2, 4, 4);
    }
    targetCtx.globalAlpha = 1;

    // Ripples
    for (var r = 0; r < state.ripples.length; r++) {
      var rp = state.ripples[r];
      targetCtx.save();
      targetCtx.globalAlpha = Math.max(0, rp.alpha);
      targetCtx.strokeStyle = rp.color;
      targetCtx.lineWidth = 2;
      targetCtx.beginPath();
      targetCtx.arc(rp.x * w + shiftX, rp.y * h, rp.radius, 0, Math.PI * 2);
      targetCtx.stroke();
      if (rp.label) {
        targetCtx.fillStyle = rp.color;
        targetCtx.font = 'bold 10px ui-monospace, Menlo, monospace';
        targetCtx.textAlign = 'center';
        targetCtx.fillText(rp.label, rp.x * w + shiftX, rp.y * h - rp.radius * 0.5);
      }
      targetCtx.restore();
    }

    // Worker bees
    for (var a = 0; a < state.agents.length; a++) {
      var ag = state.agents[a];
      var col = ROLE_COLORS[String(ag.role || '').toLowerCase()] || '#38bdf8';
      drawPixelBee(targetCtx, ag.x * w + shiftX, ag.y * h, col, ag.phase, now, ag.id, ag.level);
    }

    targetCtx.restore();
  }

  function loop(now) {
    if (ctx && canvas) {
      renderFrame(ctx, canvas.width, canvas.height, now);
    }
    rafID = window.requestAnimationFrame(loop);
  }

  function init() {
    canvas = document.getElementById('arena');
    if (!canvas) return;
    ctx = canvas.getContext('2d');
    syncAgents(createDemoSnapshot().agents, 'demo');

    canvas.addEventListener('pointerdown', function (e) {
      state.dragging = true;
      state.lastCamX = e.clientX;
    });
    window.addEventListener('pointermove', function (e) {
      if (!state.dragging) return;
      state.camX += (e.clientX - state.lastCamX) * 0.12;
      state.camX = Math.max(-24, Math.min(24, state.camX));
    });
    window.addEventListener('pointerup', function () {
      state.dragging = false;
    });

    if (!rafID) {
      rafID = window.requestAnimationFrame(loop);
    }
  }

  function mkEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = String(text);
    return node;
  }

  function setText(id, val) {
    var el = document.getElementById(id);
    if (el) el.textContent = String(val == null ? '' : val);
  }

  function renderDeck(snap, sseFrames) {
    var budget = Number(snap.budgetUSD) || 12;
    var cost = Number(snap.costUSD) || 0;
    var ev = Number(snap.verifiedEV) || 0;
    var bankedPct = budget > 0 ? Math.max(0, Math.round((1 - cost / budget) * 100)) : 0;
    var roi = cost > 0 ? Math.round(ev / cost) : 0;

    setText('hud-regime', snap.regime || 'thompson_whittle');
    setText('hud-cost', '$' + cost.toFixed(2) + ' / $' + budget.toFixed(2));
    setText('hud-cost-sub', bankedPct + '% budget remaining');
    setText('hud-ev', '$' + Math.round(ev).toLocaleString('en-US'));
    setText('hud-ev-sub', '0.0% FP · ' + roi.toLocaleString('en-US') + 'x ROI');
    setText('hud-lambda', Number(snap.shadowPrice) > 0 ? '$' + Math.round(Number(snap.shadowPrice)).toLocaleString('en-US') : '—');
    setText('hud-proofs', String((snap.proofs || []).length) + ' cpr1');
    setText('hud-mesh', String(snap.meshNodes || (snap.agents || []).length) + ' nodes');
    setText('hud-mesh-sub', String(sseFrames || 0) + ' SSE frames');
    setText('board-project-label', 'project: ' + (snap.projectSlug || 'demo-arena'));

    var opNameEl = document.getElementById('operator-name');
    if (opNameEl && document.activeElement !== opNameEl && snap.operator && snap.operator.operator_name) {
      opNameEl.value = snap.operator.operator_name;
    }
    if (snap.operator) {
      setText('operator-rank-meta', (snap.operator.operator_name || 'Operator') + ' · Lv.' + (snap.operator.level || 1) + ' ' + (snap.operator.title || ''));
    }

    renderKanban(snap.tasks || []);
    renderLeaderboard(snap.agents || [], snap.achievements || []);
    renderProofs(snap.proofs || []);
  }

  function renderKanban(tasks) {
    var cols = {
      todo: document.getElementById('col-todo'),
      in_progress: document.getElementById('col-progress'),
      done: document.getElementById('col-done')
    };
    var counts = { todo: 0, in_progress: 0, done: 0 };
    Object.keys(cols).forEach(function (k) {
      if (cols[k]) cols[k].replaceChildren();
    });
    for (var i = 0; i < tasks.length; i++) {
      var task = tasks[i];
      var st = String(task.column || task.status || 'todo').toLowerCase();
      var bucket = st === 'in_progress' || st === 'claimed' ? 'in_progress' : (st === 'done' || st === 'completed' ? 'done' : 'todo');
      counts[bucket]++;
      if (!cols[bucket]) continue;
      var card = mkEl('div', 'task-card');
      card.appendChild(mkEl('div', 'task-title', task.title || task.id || 'Untitled task'));
      var meta = mkEl('div', 'task-meta');
      meta.appendChild(mkEl('span', '', (task.priority || 'P2') + ' · ' + (task.owner_agent_id || 'unassigned')));
      meta.appendChild(mkEl('span', '', 'epoch ' + String(task.fence_epoch || 1)));
      card.appendChild(meta);
      cols[bucket].appendChild(card);
    }
    setText('count-todo', counts.todo);
    setText('count-progress', counts.in_progress);
    setText('count-done', counts.done);
  }

  function renderLeaderboard(agents, achievements) {
    var list = document.getElementById('agent-leaderboard');
    if (list) {
      list.replaceChildren();
      for (var i = 0; i < agents.length; i++) {
        var a = agents[i];
        var card = mkEl('div', 'agent-card');
        card.appendChild(mkEl('div', 'agent-name', (a.agent_id || 'agent') + ' · Lv.' + String(a.level || 1)));
        var meta = mkEl('div', 'agent-meta');
        meta.appendChild(mkEl('span', '', String(a.role || 'worker')));
        meta.appendChild(mkEl('span', '', String(a.xp || 0) + ' XP · ' + String(a.verified_findings || 0) + ' verified'));
        card.appendChild(meta);
        var bar = mkEl('div', 'xp-bar');
        var fill = mkEl('div', 'xp-fill');
        fill.style.width = String(Math.min(100, ((Number(a.xp) || 0) % 200) / 2)) + '%';
        bar.appendChild(fill);
        card.appendChild(bar);
        list.appendChild(card);
      }
    }
    var tree = document.getElementById('achievement-tree');
    if (tree) {
      tree.replaceChildren();
      for (var j = 0; j < achievements.length; j++) {
        var ach = achievements[j];
        if (ach && typeof ach === 'object') {
          if (ach.unlocked === false) continue;
          tree.appendChild(mkEl('span', 'pill', ach.name || ach.id || 'Achievement'));
        } else if (ach) {
          tree.appendChild(mkEl('span', 'pill', String(ach)));
        }
      }
    }
  }

  function renderProofs(proofs) {
    var list = document.getElementById('proof-list');
    if (!list) return;
    list.replaceChildren();
    if (!proofs.length) {
      list.appendChild(mkEl('div', 'proof-card', 'No sealed cpr1 receipts yet for this project.'));
      return;
    }
    for (var i = 0; i < proofs.length; i++) {
      var p = proofs[i];
      var verdictObj = p && typeof p.verdict === 'object' && p.verdict !== null ? p.verdict : null;
      var accepted = Boolean(p.accepted || (verdictObj && verdictObj.accepted));
      var tier = (verdictObj && verdictObj.resolved_asset_tier) || p.layer || 'L2';
      var evUSD = verdictObj && Number(verdictObj.expected_value_usd) > 0
        ? '$' + Math.round(Number(verdictObj.expected_value_usd)).toLocaleString('en-US')
        : '';
      var detailText = p.endpoint || (evUSD ? tier + ' · ' + evUSD : tier);
      var badgeText = accepted ? 'Ed25519 OK' : (verdictObj ? (verdictObj.reason || 'REJECTED') : String(p.verdict || 'REJECTED'));

      var card = mkEl('div', 'proof-card' + (accepted ? ' proof-card-verified' : ''));
      var hash = String(p.receipt_hash || 'pending').slice(0, 20);
      card.appendChild(mkEl('div', 'proof-hash', 'cpr1 · ' + hash + '…'));
      var meta = mkEl('div', 'proof-meta');
      meta.appendChild(mkEl('span', '', detailText));
      meta.appendChild(mkEl('span', accepted ? 'badge badge-emerald' : 'badge badge-amber', badgeText));
      card.appendChild(meta);
      list.appendChild(card);
    }
  }

  window.CopatelColony = {
    init: init,
    createDemoSnapshot: createDemoSnapshot,
    syncAgents: syncAgents,
    triggerRipple: triggerRipple,
    renderFrame: renderFrame,
    renderDeck: renderDeck,
    renderProofs: renderProofs
  };
})();
