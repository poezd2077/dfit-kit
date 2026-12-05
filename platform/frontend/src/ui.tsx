// Общие кусочки интерфейса: панель, таблица, метки, форма случая.
import { Component, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { post } from './api';
import { useToast } from './toast';
import { useTranslation } from 'react-i18next';
import type { CaseInput, Extracted, IncidentStatus, IndicatorInput, IndicatorType, Priority, RequestStatus, ServiceStatus } from './types';
import { INDICATOR_TYPES, FINANCIAL_TYPES, indicatorPath } from './util';

export function Panel({ title, right, flush = true, children }: { title: ReactNode; right?: ReactNode; flush?: boolean; children: ReactNode }) {
  return (
    <section className="panel">
      <div className="ph">{title}{right != null && <span className="r">{right}</span>}</div>
      <div className={'pb' + (flush ? ' flush' : '')}>{children}</div>
    </section>
  );
}

export function Table({ heads, children }: { heads: (string | { text: string; num?: boolean })[]; children: ReactNode }) {
  return (
    <div className="scroll">
      <table>
        <thead>
          <tr>{heads.map((h, i) => typeof h === 'string'
            ? <th key={i}>{h}</th>
            : <th key={i} className={h.num ? 'num' : undefined}>{h.text}</th>)}</tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export const Empty = ({ children }: { children: ReactNode }) => <div className="empty">{children}</div>;
export const Dash = () => <span className="dim">—</span>;

export function StatusTag({ status }: { status: IncidentStatus }) {
  const { t } = useTranslation();
  return <span className={'tag ' + status}>{t('status.' + status)}</span>;
}
export function TypeTag({ type }: { type: IndicatorType }) {
  const { t } = useTranslation();
  return <span className={'tag ' + type}>{t('type.' + type, type)}</span>;
}
export function RequestTag({ status }: { status: RequestStatus }) {
  const { t } = useTranslation();
  const cls = status === 'pending' ? 'open' : status === 'accepted' ? 'up' : 'down';
  return <span className={'tag ' + cls}>{t('req.' + status)}</span>;
}
export function ServiceTag({ status }: { status: ServiceStatus }) {
  const { t } = useTranslation();
  return <span className={'tag ' + (status === 'unknown' ? '' : status)}>{t('svc.' + status)}</span>;
}
export function PriorityTag({ priority }: { priority: Priority }) {
  const { t } = useTranslation();
  return <span className={'tag prio-' + priority}>{t('prio.' + priority)}</span>;
}
export const LinksBadge = ({ n }: { n: number }) => (n ? <span className="tag hit">{n}</span> : <Dash />);

export function IndicatorLink({ type, value }: { type: IndicatorType; value: string }) {
  return <Link className="mono wrap" to={indicatorPath(type, value)}>{value}</Link>;
}

let rowSeq = 0;
interface Row extends IndicatorInput { key: number }
const newRow = (): Row => ({ key: ++rowSeq, type: 'phone', value: '' });

/** Строки «тип + значение» с добавлением и удалением. */
// Пример значения в поле ввода — по выбранному типу.
const EXAMPLES: Partial<Record<IndicatorType, string>> = {
  phone: '+7 777 123 45 67 · +998 90 123 45 67', domain: 'secure-bank.kz', url: 'https://secure-bank.kz/login',
  email: 'manager@mail.ru', username: '@bank_support', name: 'Иванов Иван Иванович', other: '…',
};

export function IndicatorRows({ rows, onChange }: { rows: Row[]; onChange: (rows: Row[]) => void }) {
  const { t } = useTranslation();
  const set = (key: number, part: Partial<IndicatorInput>) => onChange(rows.map((r) => (r.key === key ? { ...r, ...part } : r)));
  return (
    <div>
      {rows.map((r) => (
        <div className="row ind" key={r.key}>
          <div className="fit">
            <select aria-label={t('form.indicatorType')} value={r.type} onChange={(e) => set(r.key, { type: e.target.value as IndicatorType })}>
              {INDICATOR_TYPES.map((k) => <option key={k} value={k}>{t('type.' + k)}</option>)}
            </select>
          </div>
          <input aria-label={t('form.indicatorValue')} placeholder={FINANCIAL_TYPES.includes(r.type) ? t('financial.' + r.type) : EXAMPLES[r.type] ?? ''} value={r.value}
            onChange={(e) => set(r.key, { value: e.target.value })} />
          <button type="button" className="ghost fit" aria-label={t('form.removeRow')}
            onClick={() => onChange(rows.filter((x) => x.key !== r.key))}>✕</button>
        </div>
      ))}
      {rows.some((r) => FINANCIAL_TYPES.includes(r.type)) && <p className="note">{t('financial.note')}</p>}
    </div>
  );
}
export const useIndicatorRows = () => useState<Row[]>(() => [newRow()]);
export const addIndicatorRow = (rows: Row[]) => [...rows, newRow()];
export const freshIndicatorRows = () => [newRow()];

/** Форма «название + описание + индикаторы»: общая для инцидента и заявки. */
export function CaseForm({ submitLabel, onSubmit }: { submitLabel: string; onSubmit: (body: CaseInput) => Promise<void> }) {
  const { t } = useTranslation();
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [rows, setRows] = useIndicatorRows();
  const [busy, setBusy] = useState(false);
  const [found, setFound] = useState<string[] | null>(null);
  const toast = useToast();
  // Разбор текста: найденные телефоны, сайты и почта добавляются в строки индикаторов.
  const extract = async () => {
    setBusy(true);
    try {
      const r = await post<Extracted>('/extract', { text: `${title}\n${description}` });
      if (!r.available) { toast.show(t('an.unavailable'), true); return; }
      const have = new Set(rows.map((x) => x.type + ':' + x.value.trim().toLowerCase()));
      const fresh = r.indicators.filter((i) => !have.has(i.type + ':' + i.value.toLowerCase()));
      const kept = rows.filter((x) => x.value.trim());
      if (fresh.length) setRows([...kept, ...fresh.map((i) => ({ ...addIndicatorRow([])[0], type: i.type, value: i.value }))]);
      setFound(r.markers);
      toast.show(r.indicators.length ? t('an.extracted', { n: r.indicators.length }) : t('an.nothing'));
    } catch (e) { toast.error(e); } finally { setBusy(false); }
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await onSubmit({
        title, description,
        indicators: rows.filter((r) => r.value.trim()).map(({ type, value }) => ({ type, value })),
      });
      setTitle(''); setDescription(''); setRows(freshIndicatorRows()); setFound(null);
    } catch { /* ошибку показывает вызывающий */ } finally { setBusy(false); }
  };
  return (
    <form onSubmit={submit}>
      <label htmlFor="case-title">{t('common.title')}</label>
      <input id="case-title" required maxLength={200} value={title} onChange={(e) => setTitle(e.target.value)} />
      <label htmlFor="case-descr">{t('common.description')}</label>
      <textarea id="case-descr" value={description} onChange={(e) => setDescription(e.target.value)} />
      <div className="actions" style={{ marginTop: 8 }}>
        <button type="button" className="ghost" disabled={busy || !(title + description).trim()} onClick={() => void extract()}>{t('an.extract')}</button>
      </div>
      {found && found.length > 0 && (
        <p className="note markers"><b>{t('an.markers')}:</b> {found.join('; ')}</p>
      )}
      <label>{t('form.indicators')}</label>
      <IndicatorRows rows={rows} onChange={setRows} />
      <div className="actions">
        <button type="button" className="ghost" onClick={() => setRows(addIndicatorRow(rows))}>{t('form.addRow')}</button>
        <button disabled={busy}>{submitLabel}</button>
      </div>
    </form>
  );
}

export function PageHead({ title, extra }: { title: ReactNode; extra?: ReactNode }) {
  return <div className="head"><h1>{title}</h1>{extra}</div>;
}

export function Loading() {
  const { t } = useTranslation();
  return <div className="empty" aria-busy="true">{t('common.loading')}</div>;
}

export function ErrorPanel({ error }: { error: unknown }) {
  const { t } = useTranslation();
  return (
    <Panel title={t('common.error')} flush={false}>
      <p>{error instanceof Error ? error.message : String(error)}</p>
      <Link to="/">← {t('common.back')}</Link>
    </Panel>
  );
}

/** Ловит сбой отрисовки страницы: показывает ошибку вместо пустого экрана. */
export class ErrorBoundary extends Component<{ children: ReactNode; resetKey?: string }, { error: unknown }> {
  state = { error: null as unknown };
  static getDerivedStateFromError(error: unknown) { return { error }; }
  componentDidUpdate(prev: { resetKey?: string }) {
    // Переход на другую страницу снимает ошибку.
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }
  render() {
    return this.state.error ? <ErrorPanel error={this.state.error} /> : this.props.children;
  }
}
