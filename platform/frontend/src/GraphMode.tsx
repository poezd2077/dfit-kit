import { lazy, Suspense, useCallback, useState } from 'react';
import { useTranslation } from 'react-i18next';
import GraphView from './GraphView';
import type { ComponentProps } from 'react';
import { Loading } from './ui';

const Graph3D = lazy(() => import('./Graph3D'));
const STORAGE_KEY = 'tip_graph_mode';
type Mode = '2d' | '3d';

export default function GraphMode(props: ComponentProps<typeof GraphView> & { emptyMessage?: string }) {
  const { t } = useTranslation();
  const [mode, setMode] = useState<Mode>(() => {
    try { return localStorage.getItem(STORAGE_KEY) === '3d' ? '3d' : '2d'; } catch { return '2d'; }
  });
  const [unavailable, setUnavailable] = useState(false);
  const change = useCallback((next: Mode) => {
    setMode(next);
    try { localStorage.setItem(STORAGE_KEY, next); } catch { /* Хранилище необязательно. */ }
  }, []);
  const fallback = useCallback(() => { setUnavailable(true); change('2d'); }, [change]);
  return <div className={'graph-mode ' + props.size}>
    <div className="graph-mode-controls" role="group" aria-label={t('graph3d.mode')}>
      <button className="ghost" aria-pressed={mode === '2d'} onClick={() => change('2d')}>{t('graph3d.two')}</button>
      <button className="ghost" aria-pressed={mode === '3d'} onClick={() => { setUnavailable(false); change('3d'); }}>{t('graph3d.three')}</button>
      {unavailable && <span role="status">{t('graph3d.unavailable')}</span>}
    </div>
    {!props.data.nodes.length ? <div className={'viz ' + props.size}><div className="blank">{props.emptyMessage ?? t('graph.empty')}</div></div> : mode === '3d' ? <Suspense fallback={<div className={'viz ' + props.size}><Loading /></div>}>
      <Graph3D data={props.data} size={props.size} colorBy={props.colorBy} onUnavailable={fallback} />
    </Suspense> : <GraphView {...props} />}
  </div>;
}
