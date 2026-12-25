/* PipelineForge Flow Renderer — deterministic left-to-right architectural SVG DAG.
 * Zero external libraries, zero innerHTML (strict CSP & XSS safe).
 */
(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const NODE_W = 166;
  const NODE_H = 56;
  const COL_GAP = 64;
  const ROW_GAP = 22;
  const PAD = 34;

  function el(tag, attrs = {}, parent = null) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (v !== undefined && v !== null) node.setAttribute(k, String(v));
    });
    if (parent) parent.appendChild(node);
    return node;
  }

  function truncate(text, max) {
    const s = String(text || "");
    return s.length > max ? `${s.slice(0, max - 1)}…` : s;
  }

  function filterGraph(graph, hideArtifacts) {
    const visibleNodes = (graph.nodes || []).filter((n) => !(hideArtifacts && n.is_artifact));
    const visibleIds = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = (graph.edges || []).filter(
      (e) => visibleIds.has(e.source) && visibleIds.has(e.target) && !(hideArtifacts && e.kind === "artifact")
    );
    return { nodes: visibleNodes, edges: visibleEdges };
  }

  function computeLayout(nodes, edges) {
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const indeg = new Map(nodes.map((n) => [n.id, 0]));
    const adj = new Map(nodes.map((n) => [n.id, []]));

    edges.forEach((e) => {
      if (!byId.has(e.source) || !byId.has(e.target)) return;
      adj.get(e.source).push(e.target);
      indeg.set(e.target, (indeg.get(e.target) || 0) + 1);
    });

    // Longest-path topological column assignment (handles rollback / cycles gracefully).
    const col = new Map();
    const queue = [];
    nodes.forEach((n) => {
      if ((indeg.get(n.id) || 0) === 0) {
        col.set(n.id, 0);
        queue.push(n.id);
      }
    });

    let safety = nodes.length * 4 + 10;
    while (queue.length && safety > 0) {
      safety -= 1;
      const u = queue.shift();
      const cu = col.get(u) || 0;
      (adj.get(u) || []).forEach((v) => {
        const nextCol = Math.min(cu + 1, 24);
        if ((col.get(v) || 0) < nextCol) col.set(v, nextCol);
        indeg.set(v, (indeg.get(v) || 1) - 1);
        if (indeg.get(v) === 0) queue.push(v);
      });
    }
    nodes.forEach((n) => {
      if (!col.has(n.id)) col.set(n.id, 0);
    });

    // Bucket nodes by column, placing rollback branches at the bottom of their column.
    const columns = new Map();
    nodes.forEach((n) => {
      const c = col.get(n.id) || 0;
      if (!columns.has(c)) columns.set(c, []);
      columns.get(c).push(n);
    });

    const kindRank = {
      trigger: 0,
      job: 1,
      step: 2,
      gate: 3,
      environment: 4,
      artifact: 5,
      registry: 6,
      unmapped: 7,
      rollback: 8,
    };

    const sortedCols = Array.from(columns.keys()).sort((a, b) => a - b);
    const positions = new Map();
    let maxHeight = 0;

    sortedCols.forEach((c, ci) => {
      const list = columns.get(c);
      list.sort((a, b) => {
        const ra = kindRank[a.kind] ?? 5;
        const rb = kindRank[b.kind] ?? 5;
        if (ra !== rb) return ra - rb;
        return (a.start_line || 0) - (b.start_line || 0);
      });
      const colHeight = list.length * NODE_H + Math.max(0, list.length - 1) * ROW_GAP;
      if (colHeight > maxHeight) maxHeight = colHeight;
    });

    sortedCols.forEach((c, ci) => {
      const list = columns.get(c);
      const colHeight = list.length * NODE_H + Math.max(0, list.length - 1) * ROW_GAP;
      const startY = PAD + Math.max(0, (maxHeight - colHeight) / 2);
      const x = PAD + ci * (NODE_W + COL_GAP);
      list.forEach((n, ri) => {
        positions.set(n.id, {
          x,
          y: startY + ri * (NODE_H + ROW_GAP),
          w: NODE_W,
          h: NODE_H,
        });
      });
    });

    const width = Math.max(420, PAD * 2 + sortedCols.length * NODE_W + Math.max(0, sortedCols.length - 1) * COL_GAP);
    const height = Math.max(220, PAD * 2 + maxHeight + 24);
    return { positions, width, height };
  }

  function drawNodeShape(group, node, pos, isSelected) {
    const { x, y, w, h } = pos;
    let stroke = "#2a3646";
    let fill = "#0d1117";
    let dash = null;
    let accent = "#38e8ff";

    if (node.kind === "trigger") {
      stroke = "#38e8ff";
      fill = "#0a171c";
      accent = "#38e8ff";
    } else if (node.kind === "job") {
      stroke = "#38e8ff";
      fill = "#0d141c";
      accent = "#38e8ff";
    } else if (node.kind === "artifact") {
      stroke = "#38c6a8";
      fill = "#0a1816";
      accent = "#38c6a8";
    } else if (node.kind === "registry") {
      stroke = "#7e95ff";
      fill = "#111524";
      accent = "#7e95ff";
    } else if (node.kind === "gate") {
      stroke = "#ffb020";
      fill = "#191308";
      accent = "#ffb020";
    } else if (node.kind === "environment") {
      stroke = node.needs_input ? "#ffb020" : "#a3ff4d";
      fill = node.needs_input ? "#191308" : "#10190c";
      dash = node.needs_input ? "5 3" : null;
      accent = node.needs_input ? "#ffb020" : "#a3ff4d";
    } else if (node.kind === "rollback") {
      stroke = "#ff5449";
      fill = "#1c1010";
      dash = "5 3";
      accent = "#ff5449";
    } else if (node.kind === "unmapped") {
      stroke = "#ffb020";
      fill = "#1a1409";
      dash = "4 3";
      accent = "#ffb020";
    } else if (node.needs_input) {
      stroke = "#ffb020";
      fill = "#191308";
      dash = "5 3";
      accent = "#ffb020";
    }

    if (isSelected) {
      el("rect", {
        x: x - 4,
        y: y - 4,
        width: w + 8,
        height: h + 8,
        rx: 4,
        fill: "none",
        stroke: "#38e8ff",
        "stroke-width": 2,
        "stroke-opacity": 0.9,
      }, group);
    }

    if (node.kind === "trigger") {
      el("rect", {
        x, y, width: w, height: h, rx: h / 2,
        fill, stroke, "stroke-width": isSelected ? 2 : 1.4,
      }, group);
    } else if (node.kind === "artifact") {
      const skew = 10;
      el("polygon", {
        points: `${x + skew},${y} ${x + w},${y} ${x + w - skew},${y + h} ${x},${y + h}`,
        fill, stroke, "stroke-width": 1.3,
      }, group);
    } else if (node.kind === "registry") {
      const ry = 8;
      el("path", {
        d: `M ${x} ${y + ry} L ${x} ${y + h - ry} A ${w / 2} ${ry} 0 0 0 ${x + w} ${y + h - ry} L ${x + w} ${y + ry}`,
        fill, stroke, "stroke-width": 1.3,
      }, group);
      el("ellipse", {
        cx: x + w / 2, cy: y + ry, rx: w / 2, ry,
        fill: "#161d30", stroke, "stroke-width": 1.3,
      }, group);
    } else if (node.kind === "gate") {
      const bevel = 14;
      el("polygon", {
        points: `${x + bevel},${y} ${x + w - bevel},${y} ${x + w},${y + h / 2} ${x + w - bevel},${y + h} ${x + bevel},${y + h} ${x},${y + h / 2}`,
        fill, stroke, "stroke-width": 1.4,
      }, group);
    } else {
      el("rect", {
        x, y, width: w, height: h, rx: 2,
        fill, stroke, "stroke-width": node.kind === "job" ? 1.5 : 1.2,
        "stroke-dasharray": dash,
      }, group);
      if (node.kind === "job") {
        el("rect", { x, y, width: w, height: 3, fill: accent }, group);
      }
    }

    // Kind tag + labels
    const tag = node.needs_input ? "NEEDS YOUR INPUT" : node.kind === "unmapped" ? "UNMAPPED STEP" : node.kind.toUpperCase();
    const tagEl = el("text", {
      x: x + (node.kind === "artifact" || node.kind === "gate" ? 16 : 10),
      y: y + (node.kind === "registry" ? 24 : 16),
      fill: accent,
      "font-family": "JetBrains Mono, monospace",
      "font-size": 7.5,
      "font-weight": 600,
      "letter-spacing": 0.6,
    }, group);
    tagEl.textContent = truncate(tag, 24);

    const titleEl = el("text", {
      x: x + (node.kind === "artifact" || node.kind === "gate" ? 16 : 10),
      y: y + (node.kind === "registry" ? 39 : 33),
      fill: "#ecf1f8",
      "font-family": "Space Grotesk, sans-serif",
      "font-size": 11.5,
      "font-weight": 600,
    }, group);
    titleEl.textContent = truncate(node.label, 21);

    if (node.sublabel) {
      const subEl = el("text", {
        x: x + (node.kind === "artifact" || node.kind === "gate" ? 16 : 10),
        y: y + (node.kind === "registry" ? 50 : 47),
        fill: node.needs_input ? "#f6c96e" : "#7a8a9e",
        "font-family": "JetBrains Mono, monospace",
        "font-size": 8,
      }, group);
      subEl.textContent = truncate(node.sublabel, 25);
    }
  }

  function renderFlowSvg(graph, options = {}) {
    const hideArtifacts = Boolean(options.hideArtifacts);
    const selectedNodeId = options.selectedNodeId || null;
    const onSelectNode = typeof options.onSelectNode === "function" ? options.onSelectNode : null;

    const { nodes, edges } = filterGraph(graph, hideArtifacts);
    const { positions, width, height } = computeLayout(nodes, edges);

    const svg = el("svg", {
      xmlns: SVG_NS,
      viewBox: `0 0 ${width} ${height}`,
      width,
      height,
      class: "pf-flow-svg",
      role: "img",
      "aria-label": "Pipeline flow diagram",
    });

    const defs = el("defs", {}, svg);
    [
      ["flow", "#38e8ff"],
      ["artifact", "#38c6a8"],
      ["rollback", "#ff5449"],
    ].forEach(([kind, color]) => {
      const marker = el("marker", {
        id: `pf-arrow-${kind}`,
        viewBox: "0 0 10 10",
        refX: 8,
        refY: 5,
        markerWidth: 6,
        markerHeight: 6,
        orient: "auto-start-reverse",
      }, defs);
      el("path", { d: "M 0 1 L 8 5 L 0 9 z", fill: color }, marker);
    });

    const pat = el("pattern", {
      id: "pf-grid",
      width: 24,
      height: 24,
      patternUnits: "userSpaceOnUse",
    }, defs);
    el("path", { d: "M 24 0 L 0 0 0 24", fill: "none", stroke: "#18202c", "stroke-width": 0.7 }, pat);

    el("rect", { x: 0, y: 0, width, height, fill: "#07090d" }, svg);
    el("rect", { x: 0, y: 0, width, height, fill: "url(#pf-grid)", opacity: 0.75 }, svg);

    // Draw edges first so nodes sit cleanly on top.
    const edgeLayer = el("g", { class: "pf-edges" }, svg);
    edges.forEach((e) => {
      const s = positions.get(e.source);
      const t = positions.get(e.target);
      if (!s || !t) return;

      const x1 = s.x + s.w;
      const y1 = s.y + s.h / 2;
      const x2 = t.x;
      const y2 = t.y + t.h / 2;
      const dx = Math.max(28, Math.abs(x2 - x1) * 0.5);
      const d = x2 >= x1
        ? `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`
        : `M ${s.x + s.w / 2} ${s.y + s.h} C ${s.x + s.w / 2} ${Math.max(y1, y2) + 46}, ${t.x + t.w / 2} ${Math.max(y1, y2) + 46}, ${t.x + t.w / 2} ${t.y + t.h}`;

      const color = e.kind === "artifact" ? "#38c6a8" : e.kind === "rollback" ? "#ff5449" : "#38e8ff";
      el("path", {
        d,
        fill: "none",
        stroke: color,
        "stroke-width": e.kind === "artifact" ? 1.2 : 1.4,
        "stroke-opacity": e.kind === "artifact" ? 0.78 : 0.85,
        "stroke-dasharray": e.kind === "flow" ? null : "4 3",
        "marker-end": `url(#pf-arrow-${e.kind === "artifact" || e.kind === "rollback" ? e.kind : "flow"})`,
      }, edgeLayer);

      if (e.label) {
        const lx = (x1 + x2) / 2;
        const ly = (y1 + y2) / 2 - 5;
        const labelText = truncate(e.label, 20);
        const bw = Math.max(30, labelText.length * 5.2 + 10);
        el("rect", {
          x: lx - bw / 2,
          y: ly - 9,
          width: bw,
          height: 13,
          rx: 2,
          fill: "#0d1117",
          stroke: "#1e2733",
          "stroke-width": 0.8,
        }, edgeLayer);
        const lbl = el("text", {
          x: lx,
          y: ly,
          fill: e.kind === "rollback" ? "#ff8980" : e.kind === "artifact" ? "#7be2cb" : "#98f0ff",
          "font-family": "JetBrains Mono, monospace",
          "font-size": 7.5,
          "text-anchor": "middle",
        }, edgeLayer);
        lbl.textContent = labelText;
      }
    });

    // Draw nodes.
    const nodeLayer = el("g", { class: "pf-nodes" }, svg);
    nodes.forEach((node) => {
      const pos = positions.get(node.id);
      if (!pos) return;
      const g = el("g", {
        class: "pf-node",
        "data-node-id": node.id,
        style: "cursor:pointer",
      }, nodeLayer);
      drawNodeShape(g, node, pos, node.id === selectedNodeId);
      if (onSelectNode) {
        g.addEventListener("click", () => onSelectNode(node));
      }
    });

    return svg;
  }

  function exportSvg(svgEl, filename = "pipeline-flow.svg") {
    if (!svgEl) return;
    const serializer = new XMLSerializer();
    const raw = `<?xml version="1.0" encoding="UTF-8"?>\n${serializer.serializeToString(svgEl)}`;
    const blob = new Blob([raw], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportPng(svgEl, filename = "pipeline-flow.png") {
    if (!svgEl) return;
    const width = Number(svgEl.getAttribute("width")) || 960;
    const height = Number(svgEl.getAttribute("height")) || 480;
    const scale = 2;
    const serializer = new XMLSerializer();
    const raw = serializer.serializeToString(svgEl);
    const blob = new Blob([raw], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = width * scale;
      canvas.height = height * scale;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#07090d";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0, width, height);
      URL.revokeObjectURL(url);
      canvas.toBlob((pngBlob) => {
        if (!pngBlob) return;
        const pUrl = URL.createObjectURL(pngBlob);
        const a = document.createElement("a");
        a.href = pUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(pUrl);
      }, "image/png");
    };
    img.src = url;
  }

  function findNodeAtLine(graph, lineNumber) {
    if (!graph || !graph.nodes || !lineNumber) return null;
    // Prefer the narrowest (most specific) node span containing the cursor line.
    let best = null;
    let bestSpan = Infinity;
    graph.nodes.forEach((n) => {
      if (lineNumber >= n.start_line && lineNumber <= n.end_line) {
        const span = n.end_line - n.start_line;
        const preferNonArtifact = best && best.is_artifact && !n.is_artifact;
        if (span < bestSpan || (span === bestSpan && preferNonArtifact)) {
          best = n;
          bestSpan = span;
        }
      }
    });
    return best;
  }

  window.PipelineFlow = {
    renderFlowSvg,
    exportSvg,
    exportPng,
    findNodeAtLine,
  };
})();
