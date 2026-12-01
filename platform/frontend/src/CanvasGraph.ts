// Запасной визуализатор на обычном canvas: работает там, где нет WebGL.
// Силовая раскладка без сторонних библиотек; тот же вид, что у Sigma-версии.
import type { GroupBox, Point } from './graphLayout';
import type { GraphData, GraphNode } from './types';
import { TYPE_COLORS } from './util';

interface SimNode extends GraphNode { x: number; y: number; vx: number; vy: number }
interface SimEdge { s: SimNode; t: SimNode }
export interface CanvasGraphOptions {
  onOpen?: (node: GraphNode) => void; focus?: string; label?: string;
  /** Цвет рамки инцидента (например, по номеру сети). */
  incidentColor?: (node: GraphNode) => string | undefined;
  /** Готовые координаты: тогда силовая раскладка не запускается, узлы стоят на месте. */
  positions?: Map<string, Point>;
  /** Круги и подписи сетей при раскладке «каждая сеть отдельно». */
  groups?: GroupBox[];
  groupLabel?: (g: GroupBox) => string;
  /** Группа каждого узла: рёбра между группами рисуются как мосты. */
  groupOf?: Map<string, string>;
}
export interface CanvasGraphHandle { fit: () => void; destroy: () => void }

const COLORS: Record<string, string> = TYPE_COLORS;

export function mountCanvasGraph(box: HTMLElement, data: GraphData, opts: CanvasGraphOptions = {}): CanvasGraphHandle {
    const canvas = document.createElement('canvas');
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', opts.label ?? '');
    const tip = document.createElement('div');
    tip.className = 'tip';
    tip.hidden = true;
    box.append(canvas, tip);
    const ctx = canvas.getContext('2d')!;

    const fixed = !!opts.positions;
    const nodes: SimNode[] = data.nodes.map((n, i) => {
      const given = opts.positions?.get(n.id);
      if (given) return { ...n, x: given.x, y: given.y, vx: 0, vy: 0 };
      const a = i * 2.399963; // золотой угол: ровная стартовая спираль
      const r = 18 * Math.sqrt(i + 1);
      return { ...n, x: Math.cos(a) * r, y: Math.sin(a) * r, vx: 0, vy: 0 };
    });
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const edges: SimEdge[] = data.edges
      .map((e) => ({ s: byId.get(e.source), t: byId.get(e.target) }))
      .filter((e): e is SimEdge => !!e.s && !!e.t);
    const near = new Map<SimNode, Set<SimNode>>(nodes.map((n) => [n, new Set<SimNode>()]));
    for (const e of edges) { near.get(e.s)!.add(e.t); near.get(e.t)!.add(e.s); }
    // На большом графе слабее тянем к центру, иначе всё сжимается в один ком.
    const GRAVITY = 0.012 * Math.min(1, 25 / Math.sqrt(nodes.length || 1));
    if (!fixed) placeByGroups();

    // Стартовая раскладка по группам: узлы, плотно связанные между собой
    // (одна сеть мошенников), ставим рядом, а группы — по спирали от центра.
    // Группы ищем распространением меток: каждый узел берёт самую частую метку соседей.
    function placeByGroups() {
      if (nodes.length < 30) return;
      const label = new Map<SimNode, number>(nodes.map((n, i) => [n, i]));
      for (let round = 0; round < 12; round++) {
        let changed = 0;
        for (let i = 0; i < nodes.length; i++) {
          const n = nodes[(i * 7919 + round * 104729) % nodes.length]; // обход в разном порядке
          const count = new Map<number, number>();
          for (const o of near.get(n)!) count.set(label.get(o)!, (count.get(label.get(o)!) || 0) + 1);
          let best = label.get(n)!, bestCount = 0;
          for (const [l, c] of count) if (c > bestCount || (c === bestCount && l < best)) { best = l; bestCount = c; }
          if (best !== label.get(n)) { label.set(n, best); changed++; }
        }
        if (!changed) break;
      }
      const groups = new Map<number, SimNode[]>();
      for (const n of nodes) {
        const l = label.get(n)!;
        if (!groups.has(l)) groups.set(l, []);
        groups.get(l)!.push(n);
      }
      const sorted = [...groups.values()].sort((a, b) => b.length - a.length);
      let used = 0;
      sorted.forEach((members, gi) => {
        const spread = 26 * Math.sqrt(members.length);
        used += members.length;
        const a = gi * 2.399963, r = gi ? 34 * Math.sqrt(used) : 0;
        const cx = Math.cos(a) * r, cy = Math.sin(a) * r;
        members.forEach((n, j) => {
          const b = j * 2.399963, rr = spread * Math.sqrt((j + 0.5) / members.length);
          n.x = cx + Math.cos(b) * rr; n.y = cy + Math.sin(b) * rr;
        });
      });
    }

    let W = 0, H = 0, dpr = 1;
    let view = { x: 0, y: 0, k: 1 };
    let alpha = 1, raf = 0, dead = false;
    let hover: SimNode | null = null, drag: SimNode | null = null, pan: { x: number; y: number } | null = null, moved = false;
    const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const radius = (n: SimNode) => (n.kind === 'incident' ? 4 : 3 + Math.min(4, Math.sqrt(n.degree || 1) * 0.65));
    const shared = (n: SimNode) => n.kind === 'indicator' && (n.degree || 1) > 1;

    // Отталкивание действует только ближе 300 px, поэтому узлы раскладываются
    // по клеткам 300×300 и сравниваются лишь с соседними клетками, а не все со всеми.
    const CELL = 300;
    function step() {
      const grid = new Map<string, SimNode[]>();
      for (const n of nodes) {
        const key = Math.floor(n.x / CELL) + ':' + Math.floor(n.y / CELL);
        const list = grid.get(key);
        if (list) list.push(n); else grid.set(key, [n]);
      }
      for (const a of nodes) {
        const cx = Math.floor(a.x / CELL), cy = Math.floor(a.y / CELL);
        for (let gx = cx - 1; gx <= cx + 1; gx++) {
          for (let gy = cy - 1; gy <= cy + 1; gy++) {
            const list = grid.get(gx + ':' + gy);
            if (!list) continue;
            for (const b of list) {
              if (b === a) continue;
              let dx = a.x - b.x, dy = a.y - b.y;
              let d2 = dx * dx + dy * dy;
              if (d2 > 90000) continue;
              if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
              // Пара (a, b) встретится и как (b, a), поэтому толкаем только a.
              const f = (900 / d2) * alpha;
              a.vx += dx * f; a.vy += dy * f;
            }
          }
        }
        a.vx -= a.x * GRAVITY * alpha; a.vy -= a.y * GRAVITY * alpha;
      }
      for (const e of edges) {
        const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y;
        const d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = ((d - 70) / d) * 0.06 * alpha;
        e.s.vx += dx * f; e.s.vy += dy * f; e.t.vx -= dx * f; e.t.vy -= dy * f;
      }
      for (const n of nodes) {
        if (n === drag) { n.vx = n.vy = 0; continue; }
        n.vx *= 0.82; n.vy *= 0.82;
        n.x += Math.max(-12, Math.min(12, n.vx));
        n.y += Math.max(-12, Math.min(12, n.vy));
      }
      alpha *= 0.985;
    }

    function draw() {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      ctx.translate(W / 2 + view.x, H / 2 + view.y);
      ctx.scale(view.k, view.k);
      const lit = hover ? near.get(hover) : null;
      // Круги сетей и их подписи — под рёбрами и узлами.
      for (const g of opts.groups ?? []) {
        ctx.strokeStyle = '#1f1f24';
        ctx.lineWidth = 1 / view.k;
        ctx.setLineDash([4 / view.k, 4 / view.k]);
        ctx.beginPath(); ctx.arc(g.x, g.y, g.r, 0, 6.2832); ctx.stroke();
        ctx.setLineDash([]);
        const size = Math.max(11, Math.min(16, g.r / 8)) / Math.max(0.6, view.k);
        ctx.font = `${size}px "JetBrains Mono", "DejaVu Sans Mono", monospace`;
        ctx.fillStyle = '#85858c';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'bottom';
        // Подпись не шире круга: длинное название обрезается.
        let text = opts.groupLabel?.(g) ?? '';
        const room = Math.max(2 * g.r, 60 / view.k);
        while (text.length > 4 && ctx.measureText(text).width > room) text = text.slice(0, -2);
        if (text !== (opts.groupLabel?.(g) ?? '')) text = text.trimEnd() + '…';
        ctx.fillText(text, g.x, g.y - g.r - 4 / view.k);
        ctx.textAlign = 'left';
      }
      ctx.lineWidth = 1 / view.k;
      for (const e of edges) {
        const on = hover && (e.s === hover || e.t === hover);
        // Мост между сетями — пунктир красноватого цвета, чтобы не путать с рёбрами внутри сети.
        const cross = !!opts.groupOf && opts.groupOf.get(e.s.id) !== opts.groupOf.get(e.t.id);
        ctx.strokeStyle = on ? '#8a8a92' : hover ? '#1c1c20' : cross ? '#6a3434' : shared(e.t) ? '#4a4a52' : '#2a2a2e';
        if (cross) ctx.setLineDash([6 / view.k, 5 / view.k]);
        ctx.beginPath(); ctx.moveTo(e.s.x, e.s.y); ctx.lineTo(e.t.x, e.t.y); ctx.stroke();
        if (cross) ctx.setLineDash([]);
      }
      const labels = nodes.length <= 80 || (view.k > 1.6 && nodes.length <= 500);
      let labelCount = 0;
      ctx.font = 10 / view.k + 'px "JetBrains Mono", "DejaVu Sans Mono", monospace';
      ctx.textBaseline = 'middle';
      for (const n of nodes) {
        const r = radius(n);
        const faded = !!hover && n !== hover && !lit!.has(n);
        ctx.globalAlpha = faded ? 0.22 : 1;
        if (n.kind === 'incident') {
          ctx.fillStyle = n.id === opts.focus ? '#ececec' : '#000';
          ctx.strokeStyle = opts.incidentColor?.(n) ?? (n.status === 'closed' ? '#849ab2' : '#cee7fb');
          ctx.lineWidth = 1.5 / view.k;
          ctx.fillRect(n.x - r, n.y - r, r * 2, r * 2);
          ctx.strokeRect(n.x - r, n.y - r, r * 2, r * 2);
        } else {
          ctx.fillStyle = COLORS[n.type ?? 'other'] || COLORS.other;
          ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 6.2832); ctx.fill();
          if (shared(n)) {
            ctx.strokeStyle = '#64cfde'; ctx.lineWidth = 1.5 / view.k;
            ctx.beginPath(); ctx.arc(n.x, n.y, r + 3 / view.k, 0, 6.2832); ctx.stroke();
          }
        }
        if (n === hover || (lit && lit.has(n)) || (labels && labelCount < 100)) {
          labelCount++;
          ctx.fillStyle = n === hover ? '#fff' : '#9a9aa2';
          const text = n.kind === 'incident' ? '#' + n.ref : n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label;
          ctx.fillText(text, n.x + r + 4 / view.k, n.y);
        }
      }
      ctx.globalAlpha = 1;
    }

    function loop() {
      if (dead) return;
      if (alpha > 0.02 || drag) { step(); draw(); raf = requestAnimationFrame(loop); }
      else { draw(); raf = 0; }
    }
    const kick = (a: number) => { alpha = Math.max(alpha, a); if (!raf && !dead) raf = requestAnimationFrame(loop); };

    function fit() {
      if (!nodes.length || !W) return;
      let x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
      for (const n of nodes) { x0 = Math.min(x0, n.x); x1 = Math.max(x1, n.x); y0 = Math.min(y0, n.y); y1 = Math.max(y1, n.y); }
      for (const g of opts.groups ?? []) { x0 = Math.min(x0, g.x - g.r); x1 = Math.max(x1, g.x + g.r); y0 = Math.min(y0, g.y - g.r - 24); y1 = Math.max(y1, g.y + g.r); }
      const k = Math.min(2.2, Math.min((W - 120) / Math.max(1, x1 - x0), (H - 90) / Math.max(1, y1 - y0)));
      view.k = Math.max(0.15, k);
      view.x = -((x0 + x1) / 2) * view.k; view.y = -((y0 + y1) / 2) * view.k;
      if (!raf) draw();
    }

    function resize() {
      const r = box.getBoundingClientRect();
      if (!r.width || !r.height) return;
      W = r.width; H = r.height; dpr = Math.min(window.devicePixelRatio || 1, nodes.length > 500 ? 1.5 : 2);
      canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
      if (!raf) draw();
    }
    const ro = new ResizeObserver(resize);
    ro.observe(box);
    resize();

    const world = (ev: PointerEvent) => {
      const r = canvas.getBoundingClientRect();
      return { x: (ev.clientX - r.left - W / 2 - view.x) / view.k, y: (ev.clientY - r.top - H / 2 - view.y) / view.k, px: ev.clientX - r.left, py: ev.clientY - r.top };
    };
    const pick = (p: { x: number; y: number }) => {
      let best: SimNode | null = null, bd = 1e9;
      for (const n of nodes) {
        const d = Math.hypot(n.x - p.x, n.y - p.y) - radius(n);
        if (d < 6 / view.k && d < bd) { best = n; bd = d; }
      }
      return best;
    };

    canvas.addEventListener('pointerdown', (ev) => {
      const p = world(ev); moved = false;
      canvas.setPointerCapture(ev.pointerId);
      drag = pick(p);
      if (!drag) pan = { x: ev.clientX - view.x, y: ev.clientY - view.y };
      canvas.classList.add('drag');
    });
    canvas.addEventListener('pointermove', (ev) => {
      const p = world(ev);
      if (drag) {
        drag.x = p.x; drag.y = p.y; moved = true;
        // При готовой раскладке двигается только этот узел, остальные стоят.
        if (fixed) { if (!raf) draw(); } else kick(0.3);
        return;
      }
      if (pan) { view.x = ev.clientX - pan.x; view.y = ev.clientY - pan.y; moved = true; if (!raf) draw(); return; }
      const h = pick(p);
      if (h !== hover) { hover = h; canvas.style.cursor = h ? 'pointer' : ''; if (!raf) draw(); }
      if (h) {
        tip.hidden = false;
        tip.textContent = h.kind === 'incident' ? '#' + h.ref + ' · ' + h.label : h.label + ' · ' + (h.degree || 1);
        tip.style.left = Math.min(p.px + 14, W - 200) + 'px'; tip.style.top = p.py + 14 + 'px';
      } else tip.hidden = true;
    });
    const up = () => {
      const was = drag;
      drag = null; pan = null; canvas.classList.remove('drag');
      if (was && !moved && opts.onOpen) opts.onOpen(was);
    };
    canvas.addEventListener('pointerup', up);
    canvas.addEventListener('pointercancel', () => { drag = null; pan = null; canvas.classList.remove('drag'); });
    canvas.addEventListener('pointerleave', () => { if (!drag && !pan) { hover = null; tip.hidden = true; if (!raf) draw(); } });
    canvas.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const r = canvas.getBoundingClientRect();
      const mx = ev.clientX - r.left - W / 2, my = ev.clientY - r.top - H / 2;
      const k = Math.max(0.15, Math.min(5, view.k * (ev.deltaY < 0 ? 1.15 : 1 / 1.15)));
      view.x = mx - ((mx - view.x) / view.k) * k; view.y = my - ((my - view.y) / view.k) * k; view.k = k;
      if (!raf) draw();
    }, { passive: false });

    // Раскладку считаем заранее, чтобы граф не «прыгал» при открытии.
    if (fixed) {
      alpha = 0;
      fit();
      draw();
    } else {
      const warm = still ? 400 : 140;
      for (let i = 0; i < warm; i++) step();
      if (still) alpha = 0;
      fit();
      kick(still ? 0 : 0.25);
      if (still) draw();
    }

    return {
      fit,
      destroy() { dead = true; cancelAnimationFrame(raf); ro.disconnect(); canvas.remove(); tip.remove(); },
    };
  }
