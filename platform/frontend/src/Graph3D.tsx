import { useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { mountGraph3D } from './mountGraph3D';
import type { GraphData } from './types';
import { INDICATOR_TYPES, TYPE_COLORS } from './util';

interface Props {
  data: GraphData; size: 'full' | 'mid' | 'small'; colorBy?: 'status' | 'network';
  onUnavailable: () => void;
}

export default function Graph3D({ data, size, colorBy = 'status', onUnavailable }: Props) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const box = useRef<HTMLDivElement>(null);
  const fit = useRef(() => {});
  const mountedRef = useRef<ReturnType<typeof mountGraph3D> | null>(null);
  const colorRef = useRef(colorBy); colorRef.current = colorBy;
  useEffect(() => {
    const el = box.current;
    if (!el || !data.nodes.length) return;
    let cleanup = () => {};
    try {
      const probe = document.createElement('canvas');
      const gl = probe.getContext('webgl2');
      if (!gl) { onUnavailable(); return; }
      gl.getExtension('WEBGL_lose_context')?.loseContext();
      const mounted = mountGraph3D(el, data, { colorBy: colorRef.current, onOpen: navigate, onUnavailable });
      mountedRef.current = mounted;
      fit.current = mounted.fit;
      cleanup = mounted.destroy;
    } catch {
      onUnavailable();
    }
    return () => { cleanup(); mountedRef.current = null; fit.current = () => {}; };
  }, [data, navigate, onUnavailable]);
  useEffect(() => { mountedRef.current?.setColorBy(colorBy); }, [colorBy]);

  return <div className={'viz graph-3d ' + size} data-testid="graph-3d">
    <div className="sigma" ref={box} role="img" aria-label={t('graph.aria', {
      i: data.nodes.filter((n) => n.kind === 'incident').length,
      x: data.nodes.filter((n) => n.kind === 'indicator').length,
    })} />
    <div className="hint">{t(data.nodes.length ? 'graph3d.hint' : 'graph.empty')}</div>
    <div className="graph-key"><span><i />{t('graph.incident')}</span>{INDICATOR_TYPES.filter((type) => data.nodes.some((n) => n.type === type)).map((type) => <span key={type}><i style={{ background: TYPE_COLORS[type] }} />{t('type.' + type)}</span>)}<span><i className="bridge" />{t('graphUi.bridge')}</span></div>
    <div className="tools"><button className="ghost" onClick={() => fit.current()}>{t('graph.fit')}</button></div>
  </div>;
}
