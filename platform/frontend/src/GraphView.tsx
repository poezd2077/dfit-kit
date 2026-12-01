// Визуализатор на Sigma.js (WebGL): раскладка ForceAtlas2, подсветка соседей, клик открывает страницу.
// Где WebGL нет или он не запустился, рисует запасной вариант на обычном canvas.
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import Graph from 'graphology';
import Sigma from 'sigma';
import type { Settings } from 'sigma/settings';
import type { NodeDisplayData, PartialButFor } from 'sigma/types';
import forceAtlas2 from 'graphology-layout-forceatlas2';
import FA2Layout from 'graphology-layout-forceatlas2/worker';
import { createNodeBorderProgram } from '@sigma/node-border';
import { mountCanvasGraph } from './CanvasGraph';
import { separateLayout, type GroupBox } from './graphLayout';
import type { GraphData, GraphNode, IndicatorType } from './types';
import { incidentPath, INDICATOR_TYPES, indicatorPath, networkColor, TYPE_COLORS } from './util';

const MONO = '"JetBrains Mono", "DejaVu Sans Mono", ui-monospace, monospace';
const FADED = '#16202b';
const SHARED_RING = '#64cfde';

interface Props {
  data: GraphData; size: 'full' | 'mid' | 'small'; focus?: string; tools?: boolean;
  /** Чем красить рамку инцидента: статусом (по умолчанию) или номером сети. */
  colorBy?: 'status' | 'network';
  /** 'networks' — каждая сеть в своём круге; по умолчанию общая силовая раскладка. */
  layout?: 'force' | 'networks';
  /** Подпись над кругом сети. */
  groupLabel?: (g: GroupBox) => string;
  /** Для проверочной страницы: отдаёт созданный экземпляр Sigma. */
  onReady?: (renderer: Sigma) => void;
}

/** Подпись при наведении: тёмная плашка вместо белой по умолчанию. */
function drawHover(ctx: CanvasRenderingContext2D, data: PartialButFor<NodeDisplayData, 'x' | 'y' | 'size' | 'label' | 'color'>, settings: Settings) {
  const label = (data as { fullLabel?: string }).fullLabel ?? data.label;
  if (!label) return;
  const size = settings.labelSize;
  ctx.font = `${size}px ${MONO}`;
  const w = ctx.measureText(label).width;
  const x = data.x + data.size + 4;
  const y = data.y - size / 2 - 5;
  ctx.fillStyle = '#070708';
  ctx.strokeStyle = '#3a3a40';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.rect(x, y, w + 12, size + 10);
  ctx.fill();
  ctx.stroke();
  ctx.fillStyle = '#ffffff';
  ctx.fillText(label, x + 6, data.y + size / 3);
}

/** Есть ли в браузере WebGL. Проверяем один раз. */
let webglChecked: boolean | undefined;
export function hasWebGL(): boolean {
  if (webglChecked === undefined) {
    try {
      const c = document.createElement('canvas');
      webglChecked = !!(c.getContext('webgl2') || c.getContext('webgl'));
    } catch { webglChecked = false; }
  }
  return webglChecked;
}

const short = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

const byNetwork = (n: GraphNode) => (n.network != null ? networkColor(n.network) : '#55555c');

function build(data: GraphData, focus: string | undefined, colorBy: 'status' | 'network'): Graph {
  const g = new Graph({ type: 'undirected', multi: false });
  const total = data.nodes.length;
  data.nodes.forEach((n, i) => {
    // Старт по спирали: детерминированно и без наложений.
    const a = i * 2.399963, r = 10 * Math.sqrt(i + 1);
    const base = { x: Math.cos(a) * r, y: Math.sin(a) * r, type: 'bordered', kind: n.kind };
    if (n.kind === 'incident') {
      const closed = n.status === 'closed';
      g.addNode(n.id, {
        ...base, size: total > 300 ? 2.5 : 3.5, label: '#' + n.ref, fullLabel: `#${n.ref} · ${short(n.label, 60)}`,
        color: n.id === focus ? '#d9edf9' : '#0c141e',
        borderColor: colorBy === 'network' ? byNetwork(n) : closed ? '#849ab2' : '#cee7fb', to: incidentPath(n.ref ?? 0),
      });
    } else {
      const type = (n.type ?? 'other') as IndicatorType;
      const degree = n.degree ?? 1;
      const color = TYPE_COLORS[type] ?? TYPE_COLORS.other;
      g.addNode(n.id, {
        ...base, size: (total > 300 ? 2 : 3) + Math.min(4, Math.sqrt(degree) * 0.65),
        label: short(n.label, 28), fullLabel: `${short(n.label, 70)} · ${degree}`,
        color, borderColor: degree > 1 ? SHARED_RING : color, to: indicatorPath(type, n.label),
        zIndex: n.id === focus ? 2 : degree > 1 ? 1 : 0,
      });
    }
  });
  for (const e of data.edges) {
    if (g.hasNode(e.source) && g.hasNode(e.target) && !g.hasEdge(e.source, e.target)) g.addEdge(e.source, e.target);
  }
  return g;
}

export default function GraphView({ data, size, focus, tools, onReady, colorBy = 'status', layout = 'force', groupLabel }: Props) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const box = useRef<HTMLDivElement>(null);
  const fit = useRef<() => void>(() => {});
  const [engine, setEngine] = useState<'webgl' | 'canvas'>('webgl');
  const [arranging, setArranging] = useState(false);
  const go = useRef(navigate);
  go.current = navigate;
  const ready = useRef(onReady);
  ready.current = onReady;
  const labelRef = useRef(groupLabel);
  labelRef.current = groupLabel;

  const separate = useMemo(() => layout === 'networks' ? separateLayout(data) : null, [data, layout]);
  const fallbackLayout = useMemo(() => separate ?? (data.nodes.length > 400 ? separateLayout(data) : null), [separate, data]);
  useEffect(() => {
    const el = box.current;
    if (!el || data.nodes.length === 0) return;
    const ariaLabel = t('graph.aria', {
      i: data.nodes.filter((x) => x.kind === 'incident').length,
      x: data.nodes.filter((x) => x.kind === 'indicator').length,
    });
    // Раскладку «по сетям» считаем один раз и отдаём обоим рисовальщикам.
    const label = (g: GroupBox) => labelRef.current?.(g) ?? (g.network != null ? '#' + g.network : '');
    const open = (n: GraphNode) =>
      go.current(n.kind === 'incident' ? incidentPath(n.ref ?? 0) : indicatorPath(n.type ?? 'other', n.label));
    const useCanvas = () => {
      const h = mountCanvasGraph(el, data, {
        onOpen: open, focus, label: ariaLabel,
        incidentColor: colorBy === 'network' ? byNetwork : undefined,
        positions: fallbackLayout?.positions, groups: fallbackLayout?.groups, groupLabel: label, groupOf: fallbackLayout?.groupOf,
      });
      fit.current = h.fit;
      setEngine('canvas');
      setArranging(false);
      return () => h.destroy();
    };
    if (!hasWebGL()) return useCanvas();

    let cleanup: () => void = () => {};
    try {
      cleanup = startSigma();
      setEngine('webgl');
    } catch (e) {
      // WebGL есть, но не запустился (старый драйвер, потерян контекст) — рисуем на canvas.
      console.warn('Sigma.js не запустилась, граф рисуется на canvas:', e);
      el.replaceChildren();
      return useCanvas();
    }
    return cleanup;

    function startSigma(): () => void {
      const el2 = el as HTMLDivElement;
      const graph = build(data, focus, colorBy);
      const n = graph.order;
      if (separate) {
        // Готовая раскладка по сетям: силовой расчёт не нужен. В Sigma ось Y смотрит вверх.
        graph.forEachNode((id) => {
          const p = separate.positions.get(id);
          if (p) graph.mergeNodeAttributes(id, { x: p.x, y: -p.y });
        });
        // Мосты между сетями — красноватые.
        graph.forEachEdge((edge, _a, s, t) => {
          if (separate.groupOf.get(s) !== separate.groupOf.get(t)) graph.setEdgeAttribute(edge, 'color', '#6a3434');
        });
      }
      const settings = {
        ...forceAtlas2.inferSettings(graph),
        gravity: n > 600 ? 0.3 : 1,
        scalingRatio: n > 600 ? 12 : 8,
        slowDown: 4,
        barnesHutOptimize: n > 400,
      };
      let fa2: FA2Layout | null = null;
      let timer = 0;
      if (!separate && n <= 400) {
        // Небольшой граф раскладываем сразу, без анимации.
        forceAtlas2.assign(graph, { iterations: n < 60 ? 300 : 150, settings });
      }

      const renderer = new Sigma(graph, el2, {
        defaultNodeType: 'bordered',
        nodeProgramClasses: {
          bordered: createNodeBorderProgram({
            borders: [
              { size: { value: 0.28 }, color: { attribute: 'borderColor' } },
              { size: { fill: true }, color: { attribute: 'color' } },
            ],
          }),
        },
        defaultEdgeColor: n > 400 ? '#36546d' : '#43627c',
        stagePadding: tools ? 65 : 30,
        labelColor: { color: '#bacddd' },
        labelFont: MONO,
        labelSize: 11,
        labelDensity: n > 400 ? 0.04 : 0.12,
        labelGridCellSize: 100,
        labelRenderedSizeThreshold: n <= 40 ? 0 : n <= 400 ? 8 : 13,
        defaultDrawNodeHover: drawHover,
        hideEdgesOnMove: n > 1500,
        zIndex: true,
        minCameraRatio: 0.02,
        maxCameraRatio: 4,
      });
      fit.current = () => { void renderer.getCamera().animatedReset(); };
        ready.current?.(renderer);

      if (!separate && n > 400) {
        // Большой граф раскладывается в фоновом потоке, страница не подвисает.
        fa2 = new FA2Layout(graph, { settings });
        fa2.start();
        setArranging(true);
        timer = window.setTimeout(() => { fa2?.stop(); setArranging(false); }, Math.min(9000, 2500 + n * 2));
      }

      // Подписи сетей — слоем поверх Sigma, пересчитываются при каждом сдвиге камеры.
      const overlay = document.createElement('div');
      overlay.className = 'group-labels';
      el2.append(overlay);
      const tags = (separate?.groups ?? []).map((g) => {
        const tag = document.createElement('span');
        tag.textContent = label(g);
        const region = document.createElement('div');
        region.className = 'group-region';
        overlay.append(region);
        overlay.append(tag);
        return { g, tag, region };
      });
      const placeTags = () => {
        for (const { g, tag, region } of tags) {
          const top = renderer.graphToViewport({ x: g.x, y: -(g.y - g.r) });
          const left = renderer.graphToViewport({ x: g.x - g.r, y: -g.y });
          const center = renderer.graphToViewport({ x: g.x, y: -g.y });
          const radius = Math.abs(center.x - left.x);
          region.style.width = region.style.height = `${radius * 2}px`;
          region.style.transform = `translate(${center.x - radius}px, ${center.y - radius}px)`;
          tag.style.display = radius < 36 ? 'none' : '';
          // Подпись не шире круга сети.
          tag.style.maxWidth = Math.max(60, 2 * (top.x - left.x)) + 'px';
          tag.style.transform = `translate(${top.x}px, ${top.y}px) translate(-50%, -110%)`;
        }
      };
      if (tags.length) renderer.on('afterRender', placeTags);

      // Наведение: подсвечиваем узел и его соседей, остальное гасим.
      let hovered: string | null = null;
      let neighbors = new Set<string>();
      renderer.setSetting('nodeReducer', (node, attrs) => {
        if (!hovered || node === hovered || neighbors.has(node)) return attrs;
        return { ...attrs, color: FADED, borderColor: FADED, label: '', zIndex: -1 };
      });
      renderer.setSetting('edgeReducer', (edge, attrs) => {
        if (!hovered) return attrs;
        return graph.hasExtremity(edge, hovered) ? { ...attrs, color: '#8a8a92', zIndex: 1 } : { ...attrs, hidden: true };
      });
      renderer.on('enterNode', ({ node }) => {
        hovered = node; neighbors = new Set(graph.neighbors(node));
        el2.style.cursor = 'pointer';
        renderer.refresh({ skipIndexation: true });
      });
      renderer.on('leaveNode', () => {
        hovered = null; neighbors = new Set();
        el2.style.cursor = '';
        renderer.refresh({ skipIndexation: true });
      });
      renderer.on('clickNode', ({ node }) => go.current(graph.getNodeAttribute(node, 'to') as string));


      return () => {
        window.clearTimeout(timer);
        fa2?.kill();
        overlay.remove();
        renderer.kill();
      };
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, focus, colorBy, layout, separate, fallbackLayout]);

  if (data.nodes.length === 0) {
    return <div className={'viz ' + size}><div className="blank">{t('graph.empty')}</div></div>;
  }
  const incidents = data.nodes.filter((x) => x.kind === 'incident').length;
  return (
    <div className={'viz ' + size}>
      <div className="sigma" ref={box} role={engine === 'webgl' ? 'img' : undefined}
        aria-label={engine === 'webgl' ? t('graph.aria', { i: incidents, x: data.nodes.length - incidents }) : undefined} />
      <div className="hint">
        {t('graph.hint')}{tools && <> · {t('graph.nodes', { n: data.nodes.length, e: data.edges.length })}</>}
        {arranging && <> · <span className="busy">{t('graph.layout')}</span></>}
      </div>
      <div className="legend">
        <span><i className="sq" />{t('graph.incident')}</span>
        {INDICATOR_TYPES.filter((k) => data.nodes.some((n) => n.type === k)).map((k) => <span key={k}><i style={{ background: TYPE_COLORS[k] }} />{t('type.' + k).toLowerCase()}</span>)}
        <span><i style={{ background: 'transparent', border: `1px solid ${SHARED_RING}` }} />{t('graph.sharedNode')}</span>
      </div>
      {tools && (
        <div className="tools">
          <button className="ghost" onClick={() => fit.current()}>{t('graph.fit')}</button>
        </div>
      )}
    </div>
  );
}
