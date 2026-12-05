import GraphTimeline from '../GraphTimeline';
import {useAuth} from '../auth';
import {graphPeriodError,type GraphTimelineData} from '../graphTimeline';
import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get } from '../api';
import GraphMode from '../GraphMode';
import { DEFAULT_FILTER, filterGraph, type GraphFilter, type GroupBox } from '../graphLayout';
import type { GraphData, IncidentStatus, IndicatorType, NetworkList } from '../types';
import { ErrorPanel, Loading } from '../ui';
import { INDICATOR_TYPES, networkColor, networkPath, TYPE_COLORS } from '../util';

const SIZES = [1, 2, 5, 10, 20, 50];

/** Фильтр хранится в адресе страницы: им можно поделиться и он переживает обновление. */
function readFilter(p: URLSearchParams): GraphFilter {
  const types = p.get('types');
  const status = p.get('status');
  return {
    network: /^\d+$/.test(p.get('net')??'') && Number(p.get('net'))>0 ? Number(p.get('net')) : null,
    minSize: p.get('min') ? Math.max(1, Number(p.get('min'))) : (p.has('from')||p.has('to')?1:DEFAULT_FILTER.minSize),
    types: types ? (types.split(',').filter((x) => (INDICATOR_TYPES as string[]).includes(x)) as IndicatorType[]) : DEFAULT_FILTER.types,
    status: status === 'open' || status === 'closed' ? status : 'all',
    hideOneOff: p.get('oneoff') === '0',
  };
}

function writeFilter(f: GraphFilter, layout: string, color: string,from:string,to:string): URLSearchParams {
  const p = new URLSearchParams();
  if(from)p.set('from',from);if(to)p.set('to',to);
  if (f.network != null) p.set('net', String(f.network));
  if (f.minSize !== (from||to?1:DEFAULT_FILTER.minSize)) p.set('min', String(f.minSize));
  if (f.types.length !== INDICATOR_TYPES.length) p.set('types', f.types.join(','));
  if (f.status !== 'all') p.set('status', f.status);
  if (f.hideOneOff) p.set('oneoff', '0');
  if (layout !== 'networks') p.set('layout', layout);
  if (color !== 'status') p.set('color', color);
  return p;
}

export default function GraphPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const [open, setOpen] = useState(true);
  const {user}=useAuth();
  const from=params.get('from')??'',to=params.get('to')??'';
  const periodInvalid=graphPeriodError(from,to);
  const netParam=params.get('net');const net=netParam&&/^\d+$/.test(netParam)&&Number(netParam)>0?Number(netParam):null;
  const queryParams=new URLSearchParams();if(from)queryParams.set('from',from);if(to)queryParams.set('to',to);if(net)queryParams.set('net',String(net));
  const graph=useQuery({queryKey:['graph',from,to,net,user?.id,user?.permissions_revision],queryFn:()=>get<GraphData>('/graph'+(queryParams.size?'?'+queryParams:'')),enabled:!periodInvalid});
  const timeline=useQuery({queryKey:['graph-timeline',net,user?.id,user?.permissions_revision],queryFn:()=>get<GraphTimelineData>('/graph/timeline'+(net?'?net='+net:''))});
  const networks = useQuery({ queryKey: ['networks',user?.id,user?.permissions_revision], queryFn: () => get<NetworkList>('/networks') });

  const filter = readFilter(params);
  const layout = params.get('layout') === 'force' ? 'force' : 'networks';
  const colorBy = params.get('color') === 'network' ? 'network' : 'status';
  const set = (part: Partial<GraphFilter>, l = layout, c = colorBy) =>
    setParams(writeFilter({ ...filter, ...part }, l, c,from,to), { replace: true });

  const key = JSON.stringify([filter.network, filter.minSize, filter.types, filter.status, filter.hideOneOff]);
  const data = useMemo(() => (graph.data ? filterGraph(graph.data, filter) : null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [graph.data, key]);
  const titles = useMemo(() => new Map((networks.data?.networks ?? []).map((n) => [n.id, n.title])), [networks.data]);
  const groupLabel = (g: GroupBox) => g.network == null
    ? t('gf.singles', { n: g.incidents })
    : t('gf.group', { id: g.network, title: (titles.get(g.network) ?? '').slice(0, 28), n: g.incidents });

  const incidents = (data?.nodes??[]).filter((n) => n.kind === 'incident').length;
  const toggleType = (type: IndicatorType) =>
    set({ types: filter.types.includes(type) ? filter.types.filter((x) => x !== type) : [...filter.types, type] });

  return (
    <div className={'graph-page graph-workspace' + (open ? ' filters-open' : '')}>
      <div className="graph-workspace-head">
        <div><h1>{t('graphUi.title')}</h1><p>{t('graphUi.subtitle')}</p></div>
        <button className="ghost graph-filter-button" aria-expanded={open} aria-controls="graph-filter-panel" onClick={() => setOpen(!open)}>
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"><path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="2" fill="currentColor"/><circle cx="15" cy="17" r="2" fill="currentColor"/></svg>
          {t(open ? 'graphUi.hideFilters' : 'gf.show')}
        </button>
      </div>
      <GraphTimeline data={timeline.data} from={from} to={to} busy={graph.isFetching} error={periodInvalid?t('graphTime.invalid'):timeline.error?.message} onChange={(a,b)=>{const next=new URLSearchParams(params);if(a)next.set('from',a);else next.delete('from');if(b)next.set('to',b);else next.delete('to');setParams(next,{replace:true});}}/>
      <div className="graph-stage">
        {graph.error?<ErrorPanel error={graph.error}/>:!data?<div className="viz full"><Loading/></div>:<GraphMode data={data} size="full" emptyMessage={t('gf.empty')} tools colorBy={colorBy} layout={layout} groupLabel={groupLabel} />}
        {graph.data?.truncated && <div className="truncated">{t('graph.truncated')}</div>}

        <aside id="graph-filter-panel" className={'graph-filters' + (open ? '' : ' closed')} aria-label={t('gf.filters')}>
          <div className="graph-filter-title"><span>{t('gf.filters')}</span><span className="graph-filter-badge">{incidents}</span></div>
          {open && (
            <div className="body">
              <div className="shown mono">{t('gf.shown', { i: incidents, x: (data?.nodes.length??0) - incidents })}</div>

              <label htmlFor="gf-layout">{t('gf.layout')}</label>
              <select id="gf-layout" value={layout} onChange={(e) => set({}, e.target.value)}>
                <option value="networks">{t('gf.byNetworks')}</option>
                <option value="force">{t('gf.together')}</option>
              </select>

              <label htmlFor="gf-net">{t('gf.network')}</label>
              <select id="gf-net" value={filter.network ?? ''} onChange={(e) => set({ network: e.target.value ? Number(e.target.value) : null })}>
                <option value="">{t('gf.allNetworks')}</option>
                {(networks.data?.networks ?? []).map((n) => (
                  <option key={n.id} value={n.id}>#{n.id} · {n.title.slice(0, 30)} · {n.incidents}</option>
                ))}
              </select>
              {filter.network != null && (
                <div className="net-link">
                  <span className="net-dot" style={{ background: networkColor(filter.network) }} />
                  <Link to={networkPath(filter.network)}>{t('gf.openNetwork')} →</Link>
                </div>
              )}

              <label htmlFor="gf-min">{t('gf.minSize')}</label>
              <select id="gf-min" value={filter.minSize} disabled={filter.network != null} onChange={(e) => set({ minSize: Number(e.target.value) })}>
                {SIZES.map((n) => <option key={n} value={n}>{n === 1 ? t('gf.sizeAll') : t('gf.sizeFrom', { n })}</option>)}
              </select>

              <fieldset>
                <legend>{t('gf.types')}</legend>
                <div className="graph-type-grid">{INDICATOR_TYPES.map((type) => (
                  <label key={type} className="check">
                    <input type="checkbox" checked={filter.types.includes(type)} onChange={() => toggleType(type)} />
                    <i className="swatch" style={{ background: TYPE_COLORS[type] }} />{t('type.' + type)}
                  </label>
                ))}</div>
              </fieldset>

              <label htmlFor="gf-status">{t('gf.status')}</label>
              <select id="gf-status" value={filter.status} onChange={(e) => set({ status: e.target.value as 'all' | IncidentStatus })}>
                <option value="all">{t('gf.anyStatus')}</option>
                <option value="open">{t('status.open')}</option>
                <option value="closed">{t('status.closed')}</option>
              </select>

              <label className="check">
                <input type="checkbox" checked={filter.hideOneOff} onChange={(e) => set({ hideOneOff: e.target.checked })} />
                {t('gf.hideOneOff')}
              </label>

              <label htmlFor="gf-color">{t('net.colorBy')}</label>
              <select id="gf-color" value={colorBy} onChange={(e) => set({}, layout, e.target.value)}>
                <option value="network">{t('net.byNetwork')}</option>
                <option value="status">{t('net.byStatus')}</option>
              </select>

              <div className="actions"><button className="ghost" onClick={() => setParams(new URLSearchParams(), { replace: true })}>{t('gf.reset')}</button></div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
