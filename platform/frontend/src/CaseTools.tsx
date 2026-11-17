// Ведение инцидента: следователь, приоритет, срок, теги, лента с комментариями, объединение дублей.
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get } from './api';
import type { Incident, Priority, StaffUser, TimelineEvent } from './types';
import { Panel, PriorityTag } from './ui';
import { incidentPath } from './util';

const PRIORITIES: Priority[] = ['low', 'normal', 'high', 'critical'];

export const isOverdue = (inc: { due_date: string | null; status: string }) =>
  inc.status === 'open' && inc.due_date != null && inc.due_date < new Date().toISOString().slice(0, 10);

export function CasePanel({ inc, staff, onPatch }: { inc: Incident; staff: boolean; onPatch: (body: object) => void }) {
  const { t } = useTranslation();
  const people = useQuery({ queryKey: ['staff'], queryFn: () => get<{ staff: StaffUser[] }>('/staff'), enabled: staff });
  const [tags, setTags] = useState(inc.tags.join(', '));
  const saveTags = () => {
    const next = tags.split(',').map((x) => x.trim()).filter(Boolean);
    if (next.join(',') !== inc.tags.join(',')) onPatch({ tags: next });
  };
  if (!staff) {
    return (
      <Panel title={t('cases.panel')} flush={false}>
        <dl className="facts">
          <dt>{t('cases.assignee')}</dt><dd>{inc.assignee?.username ?? <span className="dim">{t('cases.nobody')}</span>}</dd>
          <dt>{t('cases.priority')}</dt><dd><PriorityTag priority={inc.priority} /></dd>
          <dt>{t('cases.due')}</dt>
          <dd>{inc.due_date ?? <span className="dim">{t('cases.noDue')}</span>}{isOverdue(inc) && <> <span className="tag overdue">{t('cases.overdue')}</span></>}</dd>
          <dt>{t('cases.tags')}</dt>
          <dd>{inc.tags.length ? <span className="tags-line">{inc.tags.map((x) => <span className="tag" key={x}>{x}</span>)}</span> : <span className="dim">{t('cases.noTags')}</span>}</dd>
        </dl>
      </Panel>
    );
  }
  return (
    <Panel title={t('cases.panel')} flush={false} right={isOverdue(inc) ? <span className="tag overdue">{t('cases.overdue')}</span> : undefined}>
      <div className="fields">
        <div>
          <label htmlFor="c-assignee">{t('cases.assignee')}</label>
          <select id="c-assignee" value={inc.assignee?.id ?? ''} onChange={(e) => onPatch({ assignee_id: e.target.value ? Number(e.target.value) : null })}>
            <option value="">{t('cases.nobody')}</option>
            {(people.data?.staff ?? (inc.assignee ? [{ id: inc.assignee.id, username: inc.assignee.username, role: 'investigator' as const }] : []))
              .map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="c-priority">{t('cases.priority')}</label>
          <select id="c-priority" value={inc.priority} onChange={(e) => onPatch({ priority: e.target.value })}>
            {PRIORITIES.map((p) => <option key={p} value={p}>{t('prio.' + p)}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="c-due">{t('cases.due')}</label>
          <input id="c-due" type="date" value={inc.due_date ?? ''} onChange={(e) => onPatch({ due_date: e.target.value || null })} />
        </div>
        <div>
          <label htmlFor="c-tags">{t('cases.tags')} · {t('cases.tagsHint')}</label>
          <input id="c-tags" value={tags} onChange={(e) => setTags(e.target.value)} onBlur={saveTags}
            onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); saveTags(); } }} />
        </div>
      </div>
    </Panel>
  );
}

function EventText({ e }: { e: TimelineEvent }) {
  const { t } = useTranslation();
  const body = e.kind === 'status' ? t('status.' + e.body, e.body) : e.kind === 'priority' ? t('prio.' + e.body, e.body) : e.body;
  if (e.kind === 'created') return <>{e.body ? t('event.createdFrom', { body }) : t('event.created')}</>;
  if (e.kind === 'assignee' && !e.body) return <>{t('event.unassigned')}</>;
  if (e.kind === 'due_date' && !e.body) return <>{t('event.dueCleared')}</>;
  if (e.kind === 'tags') return <>{t('event.tags', { body: e.body || t('cases.noTags') })}</>;
  if (e.kind === 'merged_into' || e.kind === 'merged_from') {
    const [before, after] = t('event.' + e.kind, { body: '\u0000' }).split('#\u0000');
    return <>{before}<Link to={incidentPath(Number(e.body))}>#{e.body}</Link>{after}</>;
  }
  return <>{t('event.' + e.kind, { body, defaultValue: `${e.kind} ${e.body}` })}</>;
}

export function Timeline({ events, staff, onComment }: { events: TimelineEvent[]; staff: boolean; onComment: (body: string) => Promise<void> }) {
  const { t } = useTranslation();
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try { await onComment(text); setText(''); } catch { /* ошибку показал вызывающий */ } finally { setBusy(false); }
  };
  return (
    <Panel title={t('cases.timeline')} right={events.length}>
      <ol className="timeline">
        {[...events].reverse().map((e) => (
          <li key={e.id} className={e.kind === 'comment' ? 'comment' : undefined}>
            <div className="meta">{e.created_at} UTC · {e.user ?? '—'}{e.kind === 'comment' && <> · {t('cases.comment')}</>}</div>
            {e.kind === 'comment' ? <div className="text">{e.body}</div> : <div><EventText e={e} /></div>}
          </li>
        ))}
      </ol>
      {staff && (
        <form className="inline-form" onSubmit={submit}>
          <label htmlFor="c-comment">{t('cases.comment')}</label>
          <textarea id="c-comment" required maxLength={5000} placeholder={t('cases.commentPlaceholder')} value={text} onChange={(e) => setText(e.target.value)} />
          <div className="actions"><button disabled={busy}>{t('cases.addComment')}</button></div>
        </form>
      )}
    </Panel>
  );
}

export function MergeForm({ id, onMerge }: { id: number; onMerge: (into: number) => void }) {
  const { t } = useTranslation();
  const [into, setInto] = useState('');
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (window.confirm(t('cases.mergeConfirm', { id, into }))) onMerge(Number(into));
  };
  return (
    <Panel title={t('cases.merge')} flush={false}>
      <form className="path-form" onSubmit={submit}>
        <div>
          <label htmlFor="c-merge">{t('cases.mergeInto')}</label>
          <input id="c-merge" inputMode="numeric" pattern="[0-9]+" required value={into} onChange={(e) => setInto(e.target.value)} />
        </div>
        <button className="ghost">{t('cases.mergeDo')}</button>
      </form>
      <p className="note">{t('cases.mergeHint')}</p>
    </Panel>
  );
}
