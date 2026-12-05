import { useAuth } from './auth';
import { can } from './permissions';
import { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post } from './api';
import { LANGUAGES } from './i18n';
import type { Indicator, IndicatorType } from './types';
import { Panel, TypeTag } from './ui';

interface Statement { text: string; source: string; quote: string }
interface SuggestedIndicator { type: IndicatorType; value: string; source: string; quote: string }
interface Analysis {
  model: string;
  sources: { id: string; field: 'title' | 'description'; text: string }[];
  result: {
    facts: Statement[];
    hypotheses: (Statement & { check: string })[];
    techniques: Statement[];
    indicators: SuggestedIndicator[];
    limitations: string[];
  };
}

export default function ComplaintAnalysis({ id, title, description, indicators }: {
  id: number; title: string; description: string; indicators: Indicator[];
}) {
  const { user } = useAuth();
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const [language, setLanguage] = useState(i18n.language);
  const [maxWords, setMaxWords] = useState('300');
  const [sending, setBusy] = useState(false);
  const [jobId, setJobId] = useState<number | null>(null);
  const latest = useQuery({ queryKey: ['complaint-jobs', id], queryFn: () => get<{ jobs: { id: number }[] }>(`/jobs?mine=true&kind=complaint_analysis&incident_id=${id}`), enabled: can(user, 'jobs.view') });
  const job = useQuery({ queryKey: ['job', jobId ?? latest.data?.jobs[0]?.id], queryFn: () => get<{ job: { state: string; result: Analysis | null; error: { message: string } | null } }>(`/jobs/${jobId ?? latest.data?.jobs[0]?.id}`), enabled: !!(jobId ?? latest.data?.jobs[0]?.id), refetchInterval: q => ['queued','running','cancel_requested'].includes(q.state.data?.job.state ?? 'queued') ? 1500 : false });
  const busy = sending || ['queued','running','cancel_requested'].includes(job.data?.job.state ?? '');
  const [adding, setAdding] = useState(false);
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { if (job.data?.job.result) setAnalysis(job.data.job.result); if (job.data?.job.error) setError(job.data.job.error.message); }, [job.data]);
  const valid = /^\d+$/.test(maxWords) && Number(maxWords) >= 50 && Number(maxWords) <= 2000;
  const stale = analysis != null && analysis.sources.some((s) => s.text !== (s.field === 'title' ? title : description));
  const analyze = async () => {
    if (busy || !valid) return;
    setBusy(true); setAnalysis(null); setError('');
    try {
      const result = await post<Analysis & { job_id?: number }>(`/incidents/${id}/ai/analyze`, { language, max_words: Number(maxWords) });
      if (result.job_id) setJobId(result.job_id); else setAnalysis(result);
      await qc.invalidateQueries({ queryKey: ['incident', String(id)] });
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setBusy(false); }
  };
  const add = async (item: SuggestedIndicator) => {
    if (stale || busy || adding) return;
    setAdding(true); setError('');
    try {
      await post(`/incidents/${id}/indicators`, { type: item.type, value: item.value });
      await qc.invalidateQueries();
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setAdding(false); }
  };
  const statements = (items: Statement[]) => items.length ? <ul>{items.map((item, n) => <li key={n} className="wrap">
    {item.text}<div className="note pre">[{item.source}] «{item.quote}»</div>
    {'check' in item && <p>{t('aiAnalysis.check')}: {String(item.check)}</p>}
  </li>)}</ul> : <p className="dim">{t('aiAnalysis.empty')}</p>;
  return <div id={'ai-analysis-'+id}><Panel title={t('aiAnalysis.title')} flush={false}>
    <p className="note" style={{ marginTop: 0 }}>{t('aiAnalysis.note')}</p>
    <details>
      <summary>{t('aiAnalysis.open')}</summary>
      <form onSubmit={(e) => { e.preventDefault(); void analyze(); }}>
        <div className="fields">
          <div><label htmlFor={'ai-language-' + id}>{t('aiTemplates.responseLanguage')}</label>
            <select id={'ai-language-' + id} value={language} disabled={busy} onChange={(e) => setLanguage(e.target.value)}>
              {LANGUAGES.map((l) => <option key={l.code} value={l.code}>{l.label}</option>)}
            </select>
          </div>
          <div><label htmlFor={'ai-words-' + id}>{t('aiTemplates.maxWords')}</label>
            <input id={'ai-words-' + id} type="number" required min={50} max={2000} step={1} value={maxWords} disabled={busy}
              aria-invalid={!valid} onChange={(e) => setMaxWords(e.target.value)} />
          </div>
        </div>
        <p className="note">{t('aiAnalysis.limitHint')}</p>
        <div className="actions"><button disabled={busy || adding || !valid || !description.trim()}>{busy ? t('aiAnalysis.running') : t('aiAnalysis.run')}</button></div>
      </form>
      {(jobId ?? latest.data?.jobs[0]?.id) && <p role="status"><a href="#/jobs">{t('jobs.queuedNote', { id: jobId ?? latest.data?.jobs[0]?.id })}</a></p>}
      {error && <p className="wrap" role="alert">{error}</p>}
      {analysis && <div>
        <p className="note">{t('aiAnalysis.review')} · {t('aiAnalysis.model')}: <span className="mono">{analysis.model}</span></p>
        {stale && <p role="alert">{t('aiAnalysis.stale')}</p>}
        <h3>{t('aiAnalysis.facts')}</h3>{statements(analysis.result.facts)}
        <h3>{t('aiAnalysis.hypotheses')}</h3>{statements(analysis.result.hypotheses)}
        <h3>{t('aiAnalysis.techniques')}</h3>{statements(analysis.result.techniques)}
        <h3>{t('aiAnalysis.indicators')}</h3>
        {analysis.result.indicators.length ? <ul>{analysis.result.indicators.map((item) => {
          const exists = indicators.some((known) => known.type === item.type && known.value === item.value);
          return <li key={item.type + ':' + item.value} className="wrap">
            <TypeTag type={item.type} /> <span className="mono">{item.value}</span>
            <div className="note pre">[{item.source}] «{item.quote}»</div>
            <button type="button" className="ghost" disabled={!can(user, 'indicators.manage') || exists || stale || busy || adding} onClick={() => void add(item)}>{exists ? t('aiAnalysis.exists') : t('aiAnalysis.add')}</button>
          </li>;
        })}</ul> : <p className="dim">{t('aiAnalysis.empty')}</p>}
        <h3>{t('aiAnalysis.sources')}</h3>
        <ul>{analysis.sources.map((source) => <li key={source.id}>[{source.id}] {t(source.field === 'title' ? 'aiAnalysis.sourceTitle' : 'aiAnalysis.description')} · #{id}
          <details><summary>{t('aiAnalysis.viewSource')}</summary><p className="pre wrap">{source.text}</p></details>
        </li>)}</ul>
        <h3>{t('aiAnalysis.limitations')}</h3>
        {analysis.result.limitations.length ? <ul>{analysis.result.limitations.map((text, n) => <li className="wrap" key={n}>{text}</li>)}</ul> : <p>{t('aiAnalysis.empty')}</p>}
      </div>}
    </details>
  </Panel></div>;
}
