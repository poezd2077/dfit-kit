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
      graph = new ForceGraph3D(el, { controlType: 'orbit', rendererConfig: { antialias: false } }) as unknown as ForceGraph3DInstance<Node3D, Link3D>;
      graph.renderer().setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
      let hovered: Node3D | null = null;
      const active = (n: Node3D) => !hovered || hovered.id === n.id || hovered.neighbors.has(n.id);
      const linkActive = (l: Link3D) => !hovered || endpointId(l.source) === hovered.id || endpointId(l.target) === hovered.id;
      graph.width(el.clientWidth).height(el.clientHeight)
        .backgroundColor('#070708').showNavInfo(false)
        .nodeLabel((n) => escapeGraphLabel(n.kind === 'incident' ? `#${n.ref} · ${n.label}` : n.label))
        .nodeColor((n) => active(n) ? n.color : '#25252b')
        .nodeVal((n) => n.kind === 'incident' ? 3 : 1 + Math.min(7, n.degree ?? 1))
        .nodeResolution(8)
        .linkColor((l) => !linkActive(l) ? '#151519' : l.bridge ? '#ff5f57' : hovered ? '#b0b0bb' : '#454550')
        .linkOpacity(0.65).linkDirectionalParticles(0)
        .onNodeHover((node) => {
          hovered = node ?? null;
          el.style.cursor = node ? 'pointer' : '';
          graph?.nodeColor((n) => active(n) ? n.color : '#25252b')
            .linkColor((l) => !linkActive(l) ? '#151519' : l.bridge ? '#ff5f57' : hovered ? '#b0b0bb' : '#454550');
        })
        .onNodeClick((node) => navigate(node.to))
        .cooldownTicks(160)
        .graphData(converted);
      // Слабые мосты не стягивают сети в один клубок.
      graph.d3Force('link')?.strength((link: Link3D) => link.bridge ? 0.003 : 0.15);
      graph.d3Force('center', null);
      graph.d3Force('network', (alpha: number) => {
        for (const n of converted.nodes) {
          n.vx = (n.vx ?? 0) + (n.center.x - n.x) * alpha * 0.12;
          n.vy = (n.vy ?? 0) + (n.center.y - n.y) * alpha * 0.12;
          n.vz = (n.vz ?? 0) + (n.center.z - n.z) * alpha * 0.12;
        }
      });
      // Автоповорот не используется, включая prefers-reduced-motion.
      const duration = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 300;
      fit.current = () => { graph?.zoomToFit(duration, 50); };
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
    <div className="tools"><button className="ghost" onClick={() => fit.current()}>{t('graph.fit')}</button></div>
  </div>;
}
