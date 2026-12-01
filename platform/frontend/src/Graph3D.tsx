import { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import ForceGraph3D, { type ForceGraph3DInstance } from '3d-force-graph';
import { endpointId, escapeGraphLabel, graph3dData, type Node3D, type Link3D } from './graph3dData';
import type { GraphData } from './types';

interface Props {
  data: GraphData; size: 'full' | 'mid' | 'small'; colorBy?: 'status' | 'network';
  onUnavailable: () => void;
}

export default function Graph3D({ data, size, colorBy = 'status', onUnavailable }: Props) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const box = useRef<HTMLDivElement>(null);
  const fit = useRef(() => {});
  useEffect(() => {
    const el = box.current;
    if (!el || !data.nodes.length) return;
    let graph: ForceGraph3DInstance<Node3D, Link3D> | undefined;
    let observer: ResizeObserver | undefined;
    let lostCanvas: HTMLCanvasElement | undefined;
    const visibility = () => {
      if (document.hidden) graph?.pauseAnimation(); else graph?.resumeAnimation();
    };
    const cleanup = () => {
      observer?.disconnect();
      document.removeEventListener('visibilitychange', visibility);
      lostCanvas?.removeEventListener('webglcontextlost', lost);
      if (graph) {
        const renderer = graph.renderer();
        graph.pauseAnimation();
        graph._destructor();
        // _destructor очищает сцену, controls и renderer; контекст освобождаем явно.
        renderer.forceContextLoss();
        graph = undefined;
      }
      el.replaceChildren();
      fit.current = () => {};
    };
    const lost = (event: Event) => { event.preventDefault(); cleanup(); onUnavailable(); };
    try {
      // В отличие от 2D, three.js требует именно WebGL2.
      const probe = document.createElement('canvas');
      const gl = probe.getContext('webgl2');
      if (!gl) { onUnavailable(); return; }
      gl.getExtension('WEBGL_lose_context')?.loseContext();
      const converted = graph3dData(data, colorBy);
      // Конструктор библиотеки не обобщён; типы узлов задаём для возвращённого экземпляра.
      graph = new ForceGraph3D(el, { controlType: 'orbit', rendererConfig: { antialias: data.nodes.length < 900 } }) as unknown as ForceGraph3DInstance<Node3D, Link3D>;
      graph.renderer().setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
      let hovered: Node3D | null = null;
      const nodeColor = (n: Node3D) => colorBy === 'status' && n.kind === 'incident' ? n.status === 'closed' ? '#526474' : '#a4bdcf' : n.color;
      const active = (n: Node3D) => !hovered || hovered.id === n.id || hovered.neighbors.has(n.id);
      const linkActive = (l: Link3D) => !hovered || endpointId(l.source) === hovered.id || endpointId(l.target) === hovered.id;
      graph.width(el.clientWidth).height(el.clientHeight)
        .backgroundColor('#0b1119').showNavInfo(false)
        .nodeLabel((n) => escapeGraphLabel(n.kind === 'incident' ? `#${n.ref} · ${n.label}` : n.label))
        .nodeColor((n) => hovered?.id === n.id ? '#e3f2ff' : active(n) ? nodeColor(n) : '#263440')
        .nodeVal((n) => n.kind === 'incident' ? 3 : 1 + Math.min(7, n.degree ?? 1))
        .nodeRelSize(4.3)
        .nodeResolution(data.nodes.length > 600 ? 5 : 10)
        .nodeOpacity(0.92)
        .linkColor((l) => !linkActive(l) ? '#14202b' : l.bridge ? '#bb9870' : hovered ? '#a3c5d9' : '#405b6e')
        .linkOpacity(0.35).linkWidth(0).linkDirectionalParticles(0)
        .onNodeHover((node) => {
          hovered = node ?? null;
          el.style.cursor = node ? 'pointer' : '';
          graph?.linkOpacity(node ? 0.75 : 0.35).nodeColor((n) => hovered?.id === n.id ? '#e3f2ff' : active(n) ? nodeColor(n) : '#263440')
            .linkColor((l) => !linkActive(l) ? '#14202b' : l.bridge ? '#bb9870' : hovered ? '#a3c5d9' : '#405b6e');
        })
        .onNodeClick((node) => navigate(node.to))
        .cooldownTicks(2)
        .graphData(converted);
      // Координаты фиксированы: вращение камеры не запускает тысячи расчётов физики.
      graph.d3Force('link')?.strength(0);
      graph.d3Force('charge', null);
      graph.d3Force('center', null);
      // Автоповорот не используется, включая prefers-reduced-motion.
      const duration = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 300;
      fit.current = () => { graph?.zoomToFit(duration, 30); };
      graph.cameraPosition({ x: 0, y: -350, z: 1200 });
      let fitted = false;
      graph.onEngineStop(() => { if (!fitted) { fitted = true; fit.current(); } });
      observer = new ResizeObserver(() => graph?.width(el.clientWidth).height(el.clientHeight));
      observer.observe(el);
      lostCanvas = graph.renderer().domElement;
      lostCanvas?.addEventListener('webglcontextlost', lost);
      document.addEventListener('visibilitychange', visibility);
      visibility();
    } catch {
      cleanup();
      onUnavailable();
    }
    return cleanup;
  }, [data, colorBy, navigate, onUnavailable]);

  return <div className={'viz graph-3d ' + size} data-testid="graph-3d">
    <div className="sigma" ref={box} role="img" aria-label={t('graph.aria', {
      i: data.nodes.filter((n) => n.kind === 'incident').length,
      x: data.nodes.filter((n) => n.kind === 'indicator').length,
    })} />
    <div className="hint">{t(data.nodes.length ? 'graph3d.hint' : 'graph.empty')}</div>
    <div className="graph-key"><span><i />{t('graph.incident')}</span><span><i className="indicator" />{t('graphUi.indicator')}</span><span><i className="bridge" />{t('graphUi.bridge')}</span></div>
    <div className="tools"><button className="ghost" onClick={() => fit.current()}>{t('graph.fit')}</button></div>
  </div>;
}
