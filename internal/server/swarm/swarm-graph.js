(function () {
  'use strict';

  var LANES = ['ANON', 'SURFACE', 'INTERNAL API', 'CRITICAL'];

  var graphState = {
    nodes: [],
    hyperedges: [],
    focusedNodeID: '',
    lineageSet: {},
    onSelect: null
  };

  var canvas = null;
  var ctx = null;
  var rafID = 0;

  function setGraph(snapshot) {
    if (!snapshot) return;
    graphState.nodes = Array.isArray(snapshot.nodes) ? snapshot.nodes.slice() : [];
    var edges = Array.isArray(snapshot.edges) ? snapshot.edges : snapshot.hyperedges;
    graphState.hyperedges = Array.isArray(edges) ? edges.slice() : [];
    if (graphState.focusedNodeID) {
      computeLineage(graphState.focusedNodeID, false);
    }
  }

  function clearFocus() {
    graphState.focusedNodeID = '';
    graphState.lineageSet = {};
    if (typeof graphState.onSelect === 'function') {
      graphState.onSelect(null, []);
    }
  }

  function findNode(id) {
    for (var i = 0; i < graphState.nodes.length; i++) {
      if (graphState.nodes[i].id === id) return graphState.nodes[i];
    }
    return null;
  }

  function computeLineage(nodeID, notify) {
    var node = findNode(nodeID);
    if (!node) return;
    var visited = {};
    var queue = [nodeID];
    visited[nodeID] = true;
    while (queue.length > 0) {
      var cur = queue.shift();
      for (var i = 0; i < graphState.hyperedges.length; i++) {
        var edge = graphState.hyperedges[i];
        var tails = Array.isArray(edge.tail_ids) ? edge.tail_ids : [];
        if (edge.head_id === cur) {
          for (var t = 0; t < tails.length; t++) {
            if (!visited[tails[t]]) {
              visited[tails[t]] = true;
              queue.push(tails[t]);
            }
          }
        }
        if (tails.indexOf(cur) >= 0 && edge.head_id && !visited[edge.head_id]) {
          visited[edge.head_id] = true;
          queue.push(edge.head_id);
        }
      }
    }
    graphState.focusedNodeID = nodeID;
    graphState.lineageSet = visited;
    if (notify !== false && typeof graphState.onSelect === 'function') {
      graphState.onSelect(node, Object.keys(visited));
    }
  }

  function focusNode(nodeID) {
    if (!nodeID) {
      clearFocus();
      return;
    }
    computeLineage(nodeID, false);
  }

  function nodeCoords(node, w, h) {
    var nx = typeof node.x === 'number' && node.x > 0 && node.x <= 1
      ? node.x
      : ((Number(node.layer_idx) || 0) + 0.5) / LANES.length;
    var ny = typeof node.y === 'number' && node.y > 0 && node.y <= 1 ? node.y : 0.5;
    return {
      x: 36 + nx * (w - 72),
      y: 44 + ny * (h - 74)
    };
  }

  function isVerifiedNode(node) {
    return Boolean(node && (node.verified || (Array.isArray(node.evidence_refs) && node.evidence_refs.length > 0)));
  }

  function nodeColor(node) {
    var p = Number(node.posterior) || 0;
    if (isVerifiedNode(node)) return '#22c55e';
    if (p >= 0.85) return '#f43f5e';
    if (p >= 0.55) return '#f59e0b';
    return '#38bdf8';
  }

  function renderFrame(targetCtx, w, h, now) {
    targetCtx.save();
    targetCtx.fillStyle = '#090f1c';
    targetCtx.fillRect(0, 0, w, h);

    var laneW = w / LANES.length;
    for (var l = 0; l < LANES.length; l++) {
      targetCtx.fillStyle = l % 2 === 0 ? 'rgba(15, 23, 42, 0.55)' : 'rgba(17, 26, 43, 0.35)';
      targetCtx.fillRect(l * laneW, 0, laneW, h);
      targetCtx.strokeStyle = 'rgba(51, 78, 120, 0.35)';
      targetCtx.beginPath();
      targetCtx.moveTo(l * laneW, 0);
      targetCtx.lineTo(l * laneW, h);
      targetCtx.stroke();

      targetCtx.fillStyle = '#8ea2c2';
      targetCtx.font = 'bold 10px ui-monospace, Menlo, monospace';
      targetCtx.textAlign = 'center';
      targetCtx.fillText(LANES[l], l * laneW + laneW / 2, 20);
    }

    var hasFocus = graphState.focusedNodeID !== '';

    for (var e = 0; e < graphState.hyperedges.length; e++) {
      var edge = graphState.hyperedges[e];
      var head = findNode(edge.head_id);
      if (!head) continue;
      var headPos = nodeCoords(head, w, h);
      var tails = Array.isArray(edge.tail_ids) ? edge.tail_ids : [];
      var tailPoints = [];
      for (var t = 0; t < tails.length; t++) {
        var tn = findNode(tails[t]);
        if (tn) tailPoints.push({ node: tn, pos: nodeCoords(tn, w, h) });
      }
      if (tailPoints.length === 0) continue;

      var edgeHighlighted = !hasFocus || Boolean(graphState.lineageSet[edge.head_id]);
      targetCtx.globalAlpha = edgeHighlighted ? 0.92 : 0.2;

      if (tailPoints.length === 1) {
        drawFlowLine(targetCtx, tailPoints[0].pos, headPos, '#38bdf8', now, e);
      } else {
        var jx = 0;
        var jy = 0;
        for (var k = 0; k < tailPoints.length; k++) {
          jx += tailPoints[k].pos.x;
          jy += tailPoints[k].pos.y;
        }
        jx = (jx / tailPoints.length + headPos.x) * 0.5;
        jy = (jy / tailPoints.length + headPos.y) * 0.5;
        var junction = { x: jx, y: jy };

        for (var m = 0; m < tailPoints.length; m++) {
          drawFlowLine(targetCtx, tailPoints[m].pos, junction, '#f59e0b', now, e + m);
        }
        drawFlowLine(targetCtx, junction, headPos, '#22c55e', now, e + 3);

        targetCtx.fillStyle = '#f59e0b';
        targetCtx.beginPath();
        targetCtx.moveTo(jx, jy - 7);
        targetCtx.lineTo(jx + 7, jy);
        targetCtx.lineTo(jx, jy + 7);
        targetCtx.lineTo(jx - 7, jy);
        targetCtx.closePath();
        targetCtx.fill();
      }
    }

    targetCtx.globalAlpha = 1;

    if (graphState.nodes.length === 0) {
      targetCtx.fillStyle = '#8ea2c2';
      targetCtx.font = '12px ui-monospace, Menlo, monospace';
      targetCtx.textAlign = 'center';
      targetCtx.fillText('No causal kill-chain nodes recorded for this project yet.', w / 2, h / 2 + 4);
      targetCtx.restore();
      return;
    }

    for (var n = 0; n < graphState.nodes.length; n++) {
      var node = graphState.nodes[n];
      var pos = nodeCoords(node, w, h);
      var color = nodeColor(node);
      var focused = !hasFocus || Boolean(graphState.lineageSet[node.id]);
      targetCtx.globalAlpha = focused ? 1 : 0.25;

      if (node.top_voi) {
        var pulse = 18 + Math.sin(now * 0.007) * 5;
        targetCtx.strokeStyle = 'rgba(245, 158, 11, 0.75)';
        targetCtx.lineWidth = 2;
        targetCtx.beginPath();
        targetCtx.arc(pos.x, pos.y, pulse, 0, Math.PI * 2);
        targetCtx.stroke();
      }

      targetCtx.fillStyle = '#0f172a';
      targetCtx.beginPath();
      targetCtx.arc(pos.x, pos.y, 15, 0, Math.PI * 2);
      targetCtx.fill();

      targetCtx.strokeStyle = color;
      targetCtx.lineWidth = node.id === graphState.focusedNodeID ? 3.5 : 2.2;
      targetCtx.beginPath();
      targetCtx.arc(pos.x, pos.y, 15, 0, Math.PI * 2);
      targetCtx.stroke();

      targetCtx.fillStyle = color;
      targetCtx.font = 'bold 9px ui-monospace, Menlo, monospace';
      targetCtx.textAlign = 'center';
      targetCtx.fillText(Math.round((Number(node.posterior) || 0) * 100) + '%', pos.x, pos.y + 3);

      targetCtx.fillStyle = '#e6eefb';
      targetCtx.font = '10px ui-monospace, Menlo, monospace';
      targetCtx.fillText(String(node.label || node.id), pos.x, pos.y + 29);

      if (node.impact_usd > 0) {
        var verified = isVerifiedNode(node);
        targetCtx.fillStyle = verified ? '#22c55e' : '#f59e0b';
        targetCtx.font = '9px ui-monospace, Menlo, monospace';
        var tag = '$' + Number(node.impact_usd).toLocaleString('en-US') + (verified ? ' cpr2' : '');
        targetCtx.fillText(tag, pos.x, pos.y - 20);
      }
    }

    targetCtx.restore();
  }

  function drawFlowLine(c, from, to, color, now, seed) {
    c.strokeStyle = color;
    c.lineWidth = 1.8;
    c.beginPath();
    c.moveTo(from.x, from.y);
    c.lineTo(to.x, to.y);
    c.stroke();

    var t = ((now * 0.00055) + seed * 0.23) % 1;
    var px = from.x + (to.x - from.x) * t;
    var py = from.y + (to.y - from.y) * t;
    c.fillStyle = '#ffffff';
    c.beginPath();
    c.arc(px, py, 2.8, 0, Math.PI * 2);
    c.fill();
  }

  function loop(now) {
    if (ctx && canvas) renderFrame(ctx, canvas.width, canvas.height, now);
    rafID = window.requestAnimationFrame(loop);
  }

  function init(onSelect) {
    graphState.onSelect = onSelect || null;
    canvas = document.getElementById('graph-canvas');
    if (!canvas) return;
    ctx = canvas.getContext('2d');

    canvas.addEventListener('click', function (evt) {
      var rect = canvas.getBoundingClientRect();
      var sx = (evt.clientX - rect.left) * (canvas.width / rect.width);
      var sy = (evt.clientY - rect.top) * (canvas.height / rect.height);
      for (var i = 0; i < graphState.nodes.length; i++) {
        var pos = nodeCoords(graphState.nodes[i], canvas.width, canvas.height);
        var dx = sx - pos.x;
        var dy = sy - pos.y;
        if (dx * dx + dy * dy <= 22 * 22) {
          computeLineage(graphState.nodes[i].id, true);
          return;
        }
      }
      clearFocus();
    });

    if (!rafID) rafID = window.requestAnimationFrame(loop);
  }

  window.CopatelGraph = {
    init: init,
    setGraph: setGraph,
    clearFocus: clearFocus,
    focusNode: focusNode,
    getNode: findNode,
    renderFrame: renderFrame
  };
})();
