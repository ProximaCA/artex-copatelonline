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
    forager: '#0ea5e9',
    alchemist: '#a78bfa',
    critic: '#f43f5e',
    guard: '#f59e0b',
    worker: '#22c55e',
    breaker: '#f43f5e',
    verifier: '#22c55e',
    scribe: '#a78bfa',
    commander: '#e2e8f0'
  };

  var state = {
    agents: [],
    ripples: [],
    particles: [],
    floats: [],
    prevXP: {},
    prevLevel: {},
    camX: 0,
    lastCamX: 0,
    dragging: false,
    demoTick: 0,
    mode: 'demo',
    onSelectProof: null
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
      meshNodes: 5,
      operator: { operator_name: 'Commander', level: 4, xp: 640, title: 'Swarm Architect' },
      agents: [
        { agent_id: 'scout-01', role: 'scout', level: 4, xp: 420, verified_findings: 2, zone: 'recon', status: 'Scanning /api/public/debug-config' },
        { agent_id: 'forager-02', role: 'forager', level: 5, xp: 540, verified_findings: 2, zone: 'bandit', status: 'EB pooling L2 BOLA arms' },
        { agent_id: 'alchemist-03', role: 'alchemist', level: 6, xp: 790, verified_findings: 4, zone: 'exploit', status: 'Chaining 3-hop token -> payout' },
        { agent_id: 'critic-04', role: 'critic', level: 5, xp: 610, verified_findings: 3, zone: 'vault', status: 'Sealing wire-attested cpr2 receipt' },
        { agent_id: 'guard-05', role: 'guard', level: 4, xp: 490, verified_findings: 1, zone: 'bandit', status: 'Enforcing $/hr budget stop-cock' }
      ],
      tasks: [
        { id: 'TSK-101', title: 'Audit /api/public/debug-config leak', column: 'done', priority: 'P1', owner_agent_id: 'scout-01', fence_epoch: 2 },
        { id: 'TSK-102', title: 'Verify /api/v2/invoices/{id} cross-tenant BOLA', column: 'done', priority: 'P0', owner_agent_id: 'forager-02', fence_epoch: 3 },
        { id: 'TSK-103', title: 'Exploit 3-hop payout scope escalation', column: 'in_progress', priority: 'P0', owner_agent_id: 'alchemist-03', fence_epoch: 4, resume_body: { last_step: 'token-exchange verified', timeout_count: 1 } },
        { id: 'TSK-104', title: 'Seal wire-attested Merkle bundle', column: 'in_progress', priority: 'P1', owner_agent_id: 'critic-04', fence_epoch: 2 },
        { id: 'TSK-105', title: 'Evaluate Smith-Kadane lookahead VoI on L1', column: 'todo', priority: 'P2', owner_agent_id: '', fence_epoch: 1 }
      ],
      achievements: ['Zero-FP Precision', '3-Hop Kill-Chain', 'cpr2 Wire Sealer', 'EB Bandit Explorer', 'Task-Body Survivor'],
      proofs: [
        {
          seq: 1,
          receipt_hash: '8a4f91e0c7b2d4a9103f8e662b1c7a4f8a4f91e0c7b2d4a9103f8e662b1c7a4f',
          chain_merkle_root: '9c1d4b80a3e7f521604d8c9a2e1f3b709c1d4b80a3e7f521604d8c9a2e1f3b70',
          timestamp_utc: '2026-12-05T12:00:05Z',
          verdict: { accepted: true, resolved_asset_tier: 'A2_MED', expected_value_usd: 4500, reason: 'cross-principal BOLA differential proof' },
          wire_witness: {
            capture_source: 'proxy_wire',
            capture_id: 'cap-8a4f91e0',
            tls_sni: 'demo.internal',
            wire_req_sha256: '8a4f91e0c7b2d4a9103f8e662b1c7a4f8a4f91e0c7b2d4a9103f8e662b1c7a4f',
            wire_resp_sha256: '1b2c3d4e5f60718293a4b5c6d7e8f9011b2c3d4e5f60718293a4b5c6d7e8f901'
          },
          evidence_chunks: [{ kind: 'req', text: 'GET /api/v2/invoices/1002 HTTP/1.1' }, { kind: 'resp', text: 'HTTP/1.1 200 OK {"tenant":"other","total":4500}' }],
          endpoint: '/api/v2/invoices/1002'
        },
        {
          seq: 2,
          receipt_hash: '3d91c4f2a608e5b17c22d904a8f1e6b33d91c4f2a608e5b17c22d904a8f1e6b3',
          chain_merkle_root: '4b7e2f19c8a1d3057e92a4c6f0b18e3d4b7e2f19c8a1d3057e92a4c6f0b18e3d',
          timestamp_utc: '2026-12-05T12:00:14Z',
          verdict: { accepted: true, resolved_asset_tier: 'A2_MED', expected_value_usd: 3500, reason: 'privileged token exchange confirmed' },
          wire_witness: {
            capture_source: 'proxy_wire',
            capture_id: 'cap-3d91c4f2',
            tls_sni: 'demo.internal',
            wire_req_sha256: '3d91c4f2a608e5b17c22d904a8f1e6b33d91c4f2a608e5b17c22d904a8f1e6b3',
            wire_resp_sha256: '2c3d4e5f60718293a4b5c6d7e8f901122c3d4e5f60718293a4b5c6d7e8f90112'
          },
          evidence_chunks: [{ kind: 'req', text: 'POST /api/v1/tokens/exchange HTTP/1.1' }, { kind: 'resp', text: 'HTTP/1.1 200 OK {"scope":"admin:payout"}' }],
          endpoint: '/api/v1/tokens/exchange'
        },
        {
          seq: 3,
          receipt_hash: 'f17c2b90e4d81a63b905c14f7e2a8d11f17c2b90e4d81a63b905c14f7e2a8d11',
          chain_merkle_root: 'e73a91c50b4d8f2619a0c3e75d1b842fe73a91c50b4d8f2619a0c3e75d1b842f',
          timestamp_utc: '2026-12-05T12:00:26Z',
          verdict: { accepted: true, resolved_asset_tier: 'A3_CRITICAL', expected_value_usd: 11500, reason: '3-hop payout escalation verified' },
          wire_witness: {
            capture_source: 'proxy_wire',
            capture_id: 'cap-f17c2b90',
            tls_sni: 'demo.internal',
            wire_req_sha256: 'f17c2b90e4d81a63b905c14f7e2a8d11f17c2b90e4d81a63b905c14f7e2a8d11',
            wire_resp_sha256: '3d4e5f60718293a4b5c6d7e8f90112233d4e5f60718293a4b5c6d7e8f9011223'
          },
          evidence_chunks: [{ kind: 'req', text: 'POST /api/internal/admin/payouts HTTP/1.1' }, { kind: 'resp', text: 'HTTP/1.1 201 Created {"payout_id":"pay_9001"}' }],
          endpoint: '/api/internal/admin/payouts'
        }
      ],
      sparkline: [
        { cost: 0.25, ev: 0, lambda: 1100 },
        { cost: 0.72, ev: 4500, lambda: 1240 },
        { cost: 1.48, ev: 8000, lambda: 1350 },
        { cost: 2.40, ev: 19500, lambda: 1420 }
      ],
      graph: {
        nodes: [
          { id: 'n1', label: 'GET /debug-config', layer_idx: 0, x: 0.14, y: 0.30, prior: 0.35, posterior: 0.94, impact_usd: 500, probe_cost_usd: 0.18, observed: true, verified: true, receipt_hash: '8a4f91e0c7b2' },
          { id: 'n2', label: 'POST /invoices/{id}', layer_idx: 1, x: 0.38, y: 0.72, prior: 0.40, posterior: 0.96, impact_usd: 4500, probe_cost_usd: 0.35, observed: true, verified: true, receipt_hash: '8a4f91e0c7b2' },
          { id: 'n3', label: 'POST /tokens/exchange', layer_idx: 1, x: 0.42, y: 0.28, prior: 0.30, posterior: 0.89, impact_usd: 3500, probe_cost_usd: 0.42, observed: true, verified: true, receipt_hash: '3d91c4f2a608' },
          { id: 'n4', label: 'SSRF /webhooks/preview', layer_idx: 2, x: 0.66, y: 0.74, prior: 0.28, posterior: 0.78, impact_usd: 8000, probe_cost_usd: 0.65, observed: false, top_voi: true },
          { id: 'n5', label: 'POST /admin/payouts', layer_idx: 3, x: 0.86, y: 0.38, prior: 0.20, posterior: 0.92, impact_usd: 15000, probe_cost_usd: 0.80, observed: true, verified: true, receipt_hash: 'f17c2b90e4d8' }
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
      if (ZONES[i].id === zoneID) return ZONES[i];
    }
    return ZONES[0];
  }

  function zoneForRole(role, index) {
    var r = String(role || '').toLowerCase();
    if (r.indexOf('scout') >= 0) return 'recon';
    if (r.indexOf('forag') >= 0 || r.indexOf('guard') >= 0) return 'bandit';
    if (r.indexOf('alchem') >= 0 || r.indexOf('break') >= 0 || r.indexOf('exploit') >= 0) return 'exploit';
    if (r.indexOf('critic') >= 0 || r.indexOf('verif') >= 0 || r.indexOf('scribe') >= 0) return 'vault';
    return ZONES[index % ZONES.length].id;
  }

  function triggerXPFloat(nx, ny, text, color) {
    state.floats.push({
      x: nx,
      y: ny,
      text: String(text || '+XP'),
      color: color || '#fbbf24',
      life: 1.0
    });
    for (var i = 0; i < 8; i++) {
      var angle = (Math.PI * 2 * i) / 8;
      state.particles.push({
        x: nx,
        y: ny,
        vx: Math.cos(angle) * 0.0028,
        vy: Math.sin(angle) * 0.0028 - 0.001,
        life: 1.0,
        color: color || '#fbbf24'
      });
    }
  }

  function syncAgents(agentList, mode) {
    state.mode = mode || 'demo';
    var existing = {};
    for (var i = 0; i < state.agents.length; i++) {
      existing[state.agents[i].id] = state.agents[i];
    }
    var list = Array.isArray(agentList) ? agentList : [];
    if (list.length === 0 && state.mode === 'demo') {
      list = createDemoSnapshot().agents;
    }
    var next = [];
    for (var j = 0; j < list.length; j++) {
      var a = list[j];
      var id = a.agent_id || ('agent-' + (j + 1));
      var role = String(a.role || 'worker').toLowerCase();
      var zoneID = a.zone || zoneForRole(role, j);
      var z = zoneByID(zoneID);
      var tx = z.x + z.w * (0.24 + ((j * 37) % 52) / 100);
      var ty = z.y + z.h * (0.24 + ((j * 29) % 52) / 100);
      var prev = existing[id];
      var curXP = Number(a.xp) || 0;
      var curLvl = Number(a.level) || 1;
      if (state.prevLevel[id] && curLvl > state.prevLevel[id]) {
        triggerXPFloat(prev ? prev.x : tx, prev ? prev.y : ty, 'LVL ' + curLvl + '!', '#fbbf24');
      } else if (state.prevXP[id] != null && curXP > state.prevXP[id]) {
        triggerXPFloat(prev ? prev.x : tx, prev ? prev.y : ty, '+' + (curXP - state.prevXP[id]) + ' XP', '#22c55e');
      }
      state.prevXP[id] = curXP;
      state.prevLevel[id] = curLvl;
      next.push({
        id: id,
        role: role,
        level: curLvl,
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
          triggerRipple('vault', 'cpr2 SEALED', '#22c55e');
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
      if (rp.alpha <= 0 || rp.radius >= rp.maxRadius) state.ripples.splice(r, 1);
    }

    for (var p = state.particles.length - 1; p >= 0; p--) {
      var pt = state.particles[p];
      pt.x += pt.vx;
      pt.y += pt.vy;
      pt.life -= 0.024;
      if (pt.life <= 0) state.particles.splice(p, 1);
    }

    for (var f = state.floats.length - 1; f >= 0; f--) {
      var fl = state.floats[f];
      fl.y -= 0.0014;
      fl.life -= 0.018;
      if (fl.life <= 0) state.floats.splice(f, 1);
    }
  }

  function drawCasteAccessory(c, x, y, role) {
    if (role.indexOf('scout') >= 0) {
      // Binoculars
      c.fillStyle = '#e0f2fe';
      c.fillRect(x - 8, y - 11, 5, 4);
      c.fillRect(x + 2, y - 11, 5, 4);
      c.fillStyle = '#0284c7';
      c.fillRect(x - 3, y - 10, 5, 2);
    } else if (role.indexOf('forag') >= 0) {
      // Radar antenna
      c.fillStyle = '#7dd3fc';
      c.fillRect(x - 1, y - 15, 2, 7);
      c.fillRect(x - 5, y - 16, 10, 2);
    } else if (role.indexOf('alchem') >= 0 || role.indexOf('break') >= 0) {
      // Glowing flask crest
      c.fillStyle = '#c4b5fd';
      c.fillRect(x - 4, y - 13, 8, 5);
      c.fillStyle = '#22c55e';
      c.fillRect(x - 2, y - 11, 4, 3);
    } else if (role.indexOf('critic') >= 0 || role.indexOf('verif') >= 0) {
      // Crimson monocle + crown pip
      c.fillStyle = '#fda4af';
      c.fillRect(x - 6, y - 12, 12, 3);
      c.fillStyle = '#fbbf24';
      c.fillRect(x + 1, y - 3, 5, 5);
    } else if (role.indexOf('guard') >= 0) {
      // Amber shield bar
      c.fillStyle = '#fcd34d';
      c.fillRect(x - 13, y - 5, 4, 12);
    } else {
      // Worker visor
      c.fillStyle = '#86efac';
      c.fillRect(x - 9, y - 3, 18, 3);
    }
  }

  function drawPixelAgent(c, px, py, role, color, phase, now, label, level) {
    var bob = Math.sin(now * 0.006 + phase) * 3;
    var wing = Math.sin(now * 0.028 + phase) * 3;
    var x = Math.round(px);
    var y = Math.round(py + bob);

    c.fillStyle = 'rgba(0, 0, 0, 0.35)';
    c.fillRect(x - 10, Math.round(py + 15), 20, 4);

    c.fillStyle = 'rgba(224, 242, 254, 0.68)';
    c.fillRect(x - 11, y - 9 + Math.round(wing), 6, 5);
    c.fillRect(x + 5, y - 9 - Math.round(wing), 6, 5);

    c.fillStyle = color;
    c.fillRect(x - 10, y - 6, 20, 14);
    c.fillStyle = '#090d16';
    c.fillRect(x - 4, y - 6, 3, 14);
    c.fillRect(x + 3, y - 6, 3, 14);

    c.fillStyle = '#ffffff';
    c.fillRect(x - 8, y - 2, 3, 3);
    c.fillRect(x - 1, y - 2, 3, 3);

    drawCasteAccessory(c, x, y, role);

    c.font = '10px ui-monospace, Menlo, monospace';
    c.textAlign = 'center';
    c.fillStyle = '#e6eefb';
    c.fillText(label + ' L' + level, x, y + 26);
  }

  function renderFrame(targetCtx, w, h, now) {
    stepSimulation(now);
    targetCtx.save();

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

    targetCtx.strokeStyle = 'rgba(148, 163, 184, 0.25)';
    targetCtx.setLineDash([5, 5]);
    targetCtx.lineWidth = 2;
    targetCtx.beginPath();
    targetCtx.moveTo(w * 0.14 + shiftX, h * 0.5);
    targetCtx.lineTo(w * 0.86 + shiftX, h * 0.5);
    targetCtx.stroke();
    targetCtx.setLineDash([]);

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

    for (var p = 0; p < state.particles.length; p++) {
      var pt = state.particles[p];
      targetCtx.globalAlpha = Math.max(0, pt.life);
      targetCtx.fillStyle = pt.color;
      targetCtx.fillRect(pt.x * w + shiftX - 2, pt.y * h - 2, 4, 4);
    }
    targetCtx.globalAlpha = 1;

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

    if (state.agents.length === 0 && state.mode === 'live') {
      targetCtx.fillStyle = '#8ea2c2';
      targetCtx.font = '12px ui-monospace, Menlo, monospace';
      targetCtx.textAlign = 'center';
      targetCtx.fillText('LIVE CONNECTED — awaiting active swarm agents...', w / 2, h / 2 + 4);
    } else {
      for (var a = 0; a < state.agents.length; a++) {
        var ag = state.agents[a];
        var col = ROLE_COLORS[ag.role] || '#38bdf8';
        drawPixelAgent(targetCtx, ag.x * w + shiftX, ag.y * h, ag.role, col, ag.phase, now, ag.id, ag.level);
      }
    }

    for (var f = 0; f < state.floats.length; f++) {
      var fl = state.floats[f];
      targetCtx.save();
      targetCtx.globalAlpha = Math.max(0, fl.life);
      targetCtx.fillStyle = fl.color;
      targetCtx.font = 'bold 11px ui-monospace, Menlo, monospace';
      targetCtx.textAlign = 'center';
      targetCtx.fillText(fl.text, fl.x * w + shiftX, fl.y * h);
      targetCtx.restore();
    }

    targetCtx.restore();
  }

  function renderSparkline(points, budgetUSD, activeIdx) {
    var sc = document.getElementById('sparkline-canvas');
    if (!sc) return;
    var c = sc.getContext('2d');
    var w = sc.width;
    var h = sc.height;
    c.clearRect(0, 0, w, h);
    c.fillStyle = '#090f1c';
    c.fillRect(0, 0, w, h);

    var pts = Array.isArray(points) && points.length > 0 ? points : [{ cost: 0, ev: 0 }];
    var maxEV = 1000;
    var maxCost = Math.max(Number(budgetUSD) || 12, 1);
    for (var i = 0; i < pts.length; i++) {
      if ((Number(pts[i].ev) || 0) > maxEV) maxEV = Number(pts[i].ev);
      if ((Number(pts[i].cost) || 0) > maxCost) maxCost = Number(pts[i].cost);
    }
    var padX = 14;
    var padY = 10;
    var innerW = w - padX * 2;
    var innerH = h - padY * 2;
    var denom = Math.max(1, pts.length - 1);

    // Budget cap dashed line
    var capY = padY + innerH * (1 - Math.min(1, (Number(budgetUSD) || 12) / maxCost));
    c.strokeStyle = 'rgba(245, 158, 11, 0.35)';
    c.setLineDash([4, 4]);
    c.beginPath();
    c.moveTo(padX, capY);
    c.lineTo(w - padX, capY);
    c.stroke();
    c.setLineDash([]);

    // EV emerald area + curve
    c.beginPath();
    for (var e = 0; e < pts.length; e++) {
      var ex = padX + (e / denom) * innerW;
      var ey = padY + innerH * (1 - Math.min(1, (Number(pts[e].ev) || 0) / maxEV));
      if (e === 0) c.moveTo(ex, ey);
      else c.lineTo(ex, ey);
    }
    c.strokeStyle = '#22c55e';
    c.lineWidth = 2;
    c.stroke();

    // Cost cyan curve
    c.beginPath();
    for (var k = 0; k < pts.length; k++) {
      var cx = padX + (k / denom) * innerW;
      var cy = padY + innerH * (1 - Math.min(1, (Number(pts[k].cost) || 0) / maxCost));
      if (k === 0) c.moveTo(cx, cy);
      else c.lineTo(cx, cy);
    }
    c.strokeStyle = '#38bdf8';
    c.lineWidth = 1.8;
    c.stroke();

    if (typeof activeIdx === 'number' && activeIdx >= 0 && activeIdx < pts.length) {
      var rx = padX + (activeIdx / denom) * innerW;
      c.strokeStyle = 'rgba(255, 255, 255, 0.65)';
      c.lineWidth = 1.5;
      c.beginPath();
      c.moveTo(rx, 2);
      c.lineTo(rx, h - 2);
      c.stroke();
    }
  }

  function loop(now) {
    if (ctx && canvas) renderFrame(ctx, canvas.width, canvas.height, now);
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
    if (!rafID) rafID = window.requestAnimationFrame(loop);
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

  function isValidProxyWireWitness(w) {
    if (!w || typeof w !== 'object') return false;
    if (String(w.capture_source || '').trim().toLowerCase() !== 'proxy_wire') return false;
    var hex64 = /^[0-9a-f]{64}$/i;
    return hex64.test(String(w.wire_req_sha256 || '').trim()) && hex64.test(String(w.wire_resp_sha256 || '').trim());
  }

  function computeProofStats(proofs) {
    var list = Array.isArray(proofs) ? proofs : [];
    var accepted = 0;
    var wireCount = 0;
    var latestRoot = '';
    for (var i = 0; i < list.length; i++) {
      var p = list[i];
      var v = p && typeof p.verdict === 'object' && p.verdict !== null ? p.verdict : null;
      if (p && (p.accepted || (v && v.accepted))) accepted++;
      if (p && isValidProxyWireWitness(p.wire_witness)) wireCount++;
      if (p && p.chain_merkle_root) latestRoot = String(p.chain_merkle_root);
    }
    var fpText = list.length === 0 ? '0.0% FP' : (((list.length - accepted) / list.length) * 100).toFixed(1) + '% rej';
    if (list.length > 0 && accepted === list.length) fpText = '0.0% FP';
    return { total: list.length, accepted: accepted, wireCount: wireCount, latestRoot: latestRoot, fpText: fpText };
  }

  function renderDeck(snap, sseFrames) {
    var budget = Number(snap.budgetUSD) || 12;
    var cost = Number(snap.costUSD) || 0;
    var ev = Number(snap.verifiedEV) || 0;
    var bankedPct = budget > 0 ? Math.max(0, Math.round((1 - cost / budget) * 100)) : 0;
    var roi = cost > 0 ? Math.round(ev / cost) : 0;
    var ps = computeProofStats(snap.proofs);

    setText('hud-regime', snap.regime || 'thompson_whittle');
    setText('hud-cost', '$' + cost.toFixed(2) + ' / $' + budget.toFixed(2));
    setText('hud-cost-sub', bankedPct + '% budget remaining');
    setText('hud-ev', '$' + Math.round(ev).toLocaleString('en-US'));
    setText('hud-ev-sub', ps.fpText + ' · ' + roi.toLocaleString('en-US') + 'x ROI');
    setText('hud-lambda', Number(snap.shadowPrice) > 0 ? '$' + Math.round(Number(snap.shadowPrice)).toLocaleString('en-US') : '—');
    setText('hud-proofs', String(ps.total) + (ps.wireCount > 0 ? ' cpr2' : ' cpr1'));
    setText('hud-proofs-sub', ps.wireCount > 0 ? String(ps.wireCount) + ' WIRE ATTESTED' : 'Ed25519 + RFC 6962');
    setText('hud-mesh', String(snap.meshNodes != null ? snap.meshNodes : (snap.agents || []).length) + ' nodes');
    setText('hud-mesh-sub', String(sseFrames || 0) + ' SSE frames');
    setText('board-project-label', 'project: ' + (snap.projectSlug || 'demo-arena'));
    setText('proof-root-meta', ps.latestRoot ? 'Merkle Root: ' + ps.latestRoot.slice(0, 16) + '…' : 'Merkle Root: unsealed');
    setText('sparkline-meta', 'EV $' + Math.round(ev).toLocaleString('en-US') + ' vs Cost $' + cost.toFixed(2) + ' · ' + ps.fpText);

    var opNameEl = document.getElementById('operator-name');
    if (opNameEl && document.activeElement !== opNameEl && snap.operator && snap.operator.operator_name) {
      opNameEl.value = snap.operator.operator_name;
    }
    if (snap.operator) {
      setText('operator-rank-meta', (snap.operator.operator_name || 'Operator') + ' · Lv.' + (snap.operator.level || 1) + ' ' + (snap.operator.title || ''));
    }

    renderSparkline(snap.sparkline || [{ cost: 0, ev: 0 }, { cost: cost, ev: ev }], budget, snap.sparklineCursor);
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
      var rightText = 'epoch ' + String(task.fence_epoch || 1);
      if (task.resume_body && (task.resume_body.timeout_count > 0 || task.resume_body.last_step)) {
        rightText += ' · resumed';
      }
      meta.appendChild(mkEl('span', '', rightText));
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
      list.appendChild(mkEl('div', 'proof-card', 'No sealed cpr1/cpr2 receipts yet for this project.'));
      return;
    }
    for (var i = 0; i < proofs.length; i++) {
      (function (p) {
        var verdictObj = p && typeof p.verdict === 'object' && p.verdict !== null ? p.verdict : null;
        var accepted = Boolean(p.accepted || (verdictObj && verdictObj.accepted));
        var tier = (verdictObj && verdictObj.resolved_asset_tier) || p.layer || 'L2';
        var evUSD = verdictObj && Number(verdictObj.expected_value_usd) > 0
          ? '$' + Math.round(Number(verdictObj.expected_value_usd)).toLocaleString('en-US')
          : '';
        var detailText = p.endpoint || (evUSD ? tier + ' · ' + evUSD : tier);
        var validWire = isValidProxyWireWitness(p.wire_witness);
        var badgeText = validWire ? 'WIRE ATTESTED' : (accepted ? 'Ed25519 OK' : (verdictObj ? (verdictObj.reason || 'REJECTED') : String(p.verdict || 'REJECTED')));

        var card = mkEl('div', 'proof-card' + (accepted ? ' proof-card-verified' : ''));
        var hash = String(p.receipt_hash || 'pending').slice(0, 20);
        card.appendChild(mkEl('div', 'proof-hash', (validWire ? 'cpr2 · ' : 'cpr1 · ') + hash + '…'));
        var meta = mkEl('div', 'proof-meta');
        meta.appendChild(mkEl('span', '', detailText));
        meta.appendChild(mkEl('span', accepted ? 'badge badge-emerald' : 'badge badge-amber', badgeText));
        card.appendChild(meta);
        card.addEventListener('click', function () {
          if (typeof state.onSelectProof === 'function') state.onSelectProof(p);
        });
        list.appendChild(card);
      })(proofs[i]);
    }
  }

  function setOnSelectProof(cb) {
    state.onSelectProof = typeof cb === 'function' ? cb : null;
  }

  window.CopatelColony = {
    init: init,
    createDemoSnapshot: createDemoSnapshot,
    isValidProxyWireWitness: isValidProxyWireWitness,
    computeProofStats: computeProofStats,
    syncAgents: syncAgents,
    triggerRipple: triggerRipple,
    triggerXPFloat: triggerXPFloat,
    renderFrame: renderFrame,
    renderSparkline: renderSparkline,
    renderDeck: renderDeck,
    renderProofs: renderProofs,
    setOnSelectProof: setOnSelectProof
  };
})();
