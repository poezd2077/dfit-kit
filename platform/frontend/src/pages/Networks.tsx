import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get } from '../api';
import { useToast } from '../toast';
import type { NetworkList, PathResult } from '../types';
import { Dash, Empty, ErrorPanel, IndicatorLink, Loading, PageHead, Panel, StatusTag, Table, TypeTag } from '../ui';
import { incidentNodeId, incidentPath, networkColor, networkPath } from '../util';

function PathFinder() {
  const { t } = useTranslation();
  const toast = useToast();
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PathResult | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      setResult(await get<PathResult>(`/path?from=${encodeURIComponent(incidentNodeId(from))}&to=${encodeURIComponent(incidentNodeId(to))}`));
    } catch (err) { setResult(null); toast.error(err); } finally { setBusy(false); }
  };
  return (
    <Panel title={t('net.pathTitle')} flush={false}>
      <form className="path-form" onSubmit={submit}>
        <div><label htmlFor="pf">{t('net.from')}</label><input id="pf" inputMode="numeric" pattern="[0-9]+" required value={from} onChange={(e) => setFrom(e.target.value)} /></div>
        <div><label htmlFor="pt">{t('net.to')}</label><input id="pt" inputMode="numeric" pattern="[0-9]+" required value={to} onChange={(e) => setTo(e.target.value)} /></div>
        <button disabled={busy}>{t('net.find')}</button>
      </form>
      {result && (result.path ? (
        <>
          <p className="note">{t('net.pathFound', { n: result.path.length - 1 })}</p>
          <ol className="chain">
            {result.path.map((n) => (
              <li key={n.id} className={n.kind === 'incident' ? 'inc' : undefined}>
                {n.kind === 'incident'
                  ? <><Link to={incidentPath(n.ref ?? 0)}>#{n.ref} · {n.label}</Link> {n.status && <StatusTag status={n.status} />}</>
                  : <><TypeTag type={n.type ?? 'other'} /> <IndicatorLink type={n.type ?? 'other'} value={n.label} /></>}
              </li>
            ))}
          </ol>
          <p className="note">{t('net.pathNote')}</p>
        </>
      ) : <p className="note">{t('net.noPath')}</p>)}
    </Panel>
  );
}

export function NetworksPage() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { data, error } = useQuery({ queryKey: ['networks'], queryFn: () => get<NetworkList>('/networks') });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  return (
    <div>
      <PageHead title={t('net.title')} extra={<span className="dim mono">{data.networks.length} · {t('net.singles', { n: data.singles })}</span>} />
      <p className="note" style={{ margin: '0 0 12px' }}>{data.source === 'graph-service' ? t('net.byEngine') : t('net.byCore')}</p>
      <div className="grid g23">
        <div className="grid">
          <PathFinder />
          <Panel title={t('net.bridgesTitle')} right={data.bridges.length}>
            <p className="note pad" style={{ paddingTop: 10 }}>{t('net.bridgesHint')}</p>
            {data.bridges.length ? (
              <Table heads={[t('common.typeCol'), t('common.value'), t('net.connects')]}>
                {data.bridges.slice(0, 30).map((b) => (
                  <tr key={b.type + b.value}>
                    <td><TypeTag type={b.type} /></td>
                    <td><IndicatorLink type={b.type} value={b.value} /></td>
                    <td>{b.networks.map((n, i) => <span key={n}>{i > 0 && ', '}<Link to={networkPath(n)}>#{n}</Link></span>)}</td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>{t('net.noBridges')}</Empty>}
          </Panel>
        </div>
        <Panel title={t('net.found')} right={data.networks.length}>
          {data.networks.length ? (
            <Table heads={[t('net.network'), { text: t('net.incidents'), num: true }, { text: t('net.open'), num: true },
              { text: t('net.indicators'), num: true }, t('net.key'), { text: t('net.bridges'), num: true }]}>
              {data.networks.map((n) => (
                <tr key={n.id} className="click" onClick={() => navigate(networkPath(n.id))}>
                  <td className="wrap">
                    <span className="net-dot" style={{ background: networkColor(n.id) }} />
                    <Link to={networkPath(n.id)} onClick={(e) => e.stopPropagation()}>#{n.id} · {n.title}</Link>
                  </td>
                  <td className="num">{n.incidents}</td>
                  <td className="num">{n.open}</td>
                  <td className="num">{n.indicators}</td>
                  <td>{n.key ? <span onClick={(e) => e.stopPropagation()}><IndicatorLink type={n.key.type} value={n.key.value} /></span> : <Dash />}</td>
                  <td className="num">{n.bridges ? <span className="tag hit">{n.bridges}</span> : <Dash />}</td>
                </tr>
              ))}
            </Table>
          ) : <Empty>{t('net.empty')}</Empty>}
        </Panel>
      </div>
    </div>
  );
}
