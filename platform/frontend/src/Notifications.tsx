import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post } from './api';
import type { Notices } from './types';
import { incidentPath } from './util';

/** Колокольчик в шапке: число непрочитанных и список последних уведомлений. */
export function NotificationBell() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const { data } = useQuery({ queryKey: ['notifications'], queryFn: () => get<Notices>('/notifications'), refetchInterval: 30_000 });

  useEffect(() => {
    const onClick = (e: MouseEvent) => { if (box.current && !box.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('click', onClick);
    return () => document.removeEventListener('click', onClick);
  }, []);

  const toggle = () => {
    const next = !open;
    setOpen(next);
    // Открыли список — считаем прочитанным; сам список до закрытия ещё показывает, что было новым.
    if (next && data?.unread) void post('/notifications/read').then(() => qc.invalidateQueries({ queryKey: ['notifications'] }));
  };
  const unread = data?.unread ?? 0;
  return (
    <div className="bell" ref={box}>
      <button className="ghost" aria-label={t('notif.open', { n: unread })} aria-expanded={open} onClick={toggle}>🔔</button>
      {unread > 0 && <span className="count" aria-hidden="true">{unread > 99 ? '99+' : unread}</span>}
      {open && (
        <div className="drop" role="region" aria-label={t('notif.title')}>
          {data?.items.length ? data.items.map((n) => {
            const body = <>{n.text}<time>{n.created_at} UTC</time></>;
            return n.incident_id != null
              ? <Link key={n.id} className={n.read ? undefined : 'unread'} to={incidentPath(n.incident_id)} onClick={() => setOpen(false)}>{body}</Link>
              : <div key={n.id} className={'item' + (n.read ? '' : ' unread')}>{body}</div>;
          }) : <div className="item dim">{t('notif.empty')}</div>}
        </div>
      )}
    </div>
  );
}
