import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get } from './api';
import type { SearchResult } from './types';
import { TypeTag } from './ui';
import { incidentPath, indicatorPath } from './util';

/** Текст с задержкой: запрос уходит, когда человек перестал печатать. */
function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setV(value), ms);
    return () => window.clearTimeout(id);
  }, [value, ms]);
  return v;
}

export function SearchBox() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [text, setText] = useState('');
  const [open, setOpen] = useState(false);
  const [sel, setSel] = useState(-1);
  const input = useRef<HTMLInputElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const q = useDebounced(text.trim(), 180);
  const { data } = useQuery({
    queryKey: ['search', q],
    queryFn: () => get<SearchResult>('/search?q=' + encodeURIComponent(q)),
    enabled: q.length >= 2,
  });

  const items = q.length >= 2 && data
    ? [
        ...data.indicators.map((i) => ({ to: indicatorPath(i.type, i.value), kind: 'indicator' as const, i })),
        ...data.incidents.map((i) => ({ to: incidentPath(i.id), kind: 'incident' as const, i })),
      ]
    : [];
  const go = (to: string) => { navigate(to); setOpen(false); setSel(-1); input.current?.blur(); };

  // «/» ставит курсор в поиск, щелчок мимо закрывает список.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (document.activeElement?.tagName ?? '');
      if (e.key === '/' && !/^(INPUT|TEXTAREA|SELECT)$/.test(tag)) { e.preventDefault(); input.current?.focus(); input.current?.select(); }
    };
    const onClick = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('keydown', onKey);
    document.addEventListener('click', onClick);
    return () => { document.removeEventListener('keydown', onKey); document.removeEventListener('click', onClick); };
  }, []);

  const indicators = items.filter((x) => x.kind === 'indicator');
  const incidents = items.filter((x) => x.kind === 'incident');
  let n = -1;
  return (
    <div className="search" ref={box}>
      <span className="search-ico" aria-hidden="true">⌕</span>
      <input ref={input} id="q" type="search" autoComplete="off" placeholder={t('search.placeholder')} aria-label={t('search.label')}
        aria-controls="results" value={text}
        onChange={(e) => { setText(e.target.value); setOpen(true); setSel(-1); }}
        onFocus={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' && items.length) { e.preventDefault(); setSel((s) => (s + 1) % items.length); }
          else if (e.key === 'ArrowUp' && items.length) { e.preventDefault(); setSel((s) => (s - 1 + items.length) % items.length); }
          else if (e.key === 'Escape') { setOpen(false); input.current?.blur(); }
          else if (e.key === 'Enter' && open && items.length) go(items[sel >= 0 ? sel : 0].to);
        }} />
      <kbd>/</kbd>
      {open && q.length >= 2 && data && (
        <div id="results" role="listbox">
          {indicators.length > 0 && <div className="grp">{t('search.indicators')}</div>}
          {indicators.map((x) => {
            n++; const idx = n; const i = x.i as SearchResult['indicators'][number];
            return (
              <a key={x.to} role="option" aria-selected={idx === sel} className={idx === sel ? 'sel' : undefined} href={'#' + x.to}
                onClick={(e) => { e.preventDefault(); go(x.to); }}>
                <TypeTag type={i.type} /><span className="mono wrap">{i.value}</span>
                <span className="cnt">{t('search.count', { n: i.incidents })}</span>
              </a>
            );
          })}
          {incidents.length > 0 && <div className="grp">{t('search.incidents')}</div>}
          {incidents.map((x) => {
            n++; const idx = n; const i = x.i as SearchResult['incidents'][number];
            return (
              <a key={x.to} role="option" aria-selected={idx === sel} className={idx === sel ? 'sel' : undefined} href={'#' + x.to}
                onClick={(e) => { e.preventDefault(); go(x.to); }}>
                <span className="mono dim">#{i.id}</span><span className="wrap">{i.title}</span>
                <span className="cnt">{t('status.' + i.status)}</span>
              </a>
            );
          })}
          {items.length === 0 && <div className="none">{t('search.empty')}</div>}
        </div>
      )}
    </div>
  );
}
