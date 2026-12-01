import { useEffect, useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import QRCode from 'qrcode';
import { del, get, post } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { SessionRow } from '../types';
import { PageHead, Panel, Table } from '../ui';

function PasswordForm() {
  const { t } = useTranslation();
  const toast = useToast();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await post('/me/password', { current, new: next });
      setCurrent(''); setNext('');
      toast.show(t('sec.changed'));
    } catch (err) { toast.error(err); }
  };
  return (
    <Panel title={t('sec.changePassword')} flush={false}>
      <form onSubmit={submit}>
        <label htmlFor="pw-cur">{t('sec.current')}</label>
        <input id="pw-cur" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        <label htmlFor="pw-new">{t('sec.newPassword')}</label>
        <input id="pw-new" type="password" autoComplete="new-password" required minLength={10} value={next} onChange={(e) => setNext(e.target.value)} />
        <div className="actions"><button>{t('sec.changePassword')}</button></div>
      </form>
    </Panel>
  );
}

function TwoFactor() {
  const { t } = useTranslation();
  const { user, refresh } = useAuth();
  const toast = useToast();
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [qr, setQr] = useState('');
  const [code, setCode] = useState('');
  const [password, setPassword] = useState('');
  const on = !!user?.totp_enabled;

  // QR-код рисуется в браузере: секрет никуда, кроме ядра, не уходит.
  useEffect(() => {
    if (!setup) { setQr(''); return; }
    QRCode.toDataURL(setup.uri, { margin: 0, width: 360 }).then(setQr).catch(() => setQr(''));
  }, [setup]);

  const start = async () => {
    try { setSetup(await post<{ secret: string; uri: string }>('/me/totp/setup')); } catch (e) { toast.error(e); }
  };
  const enable = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await post('/me/totp/enable', { code });
      setSetup(null); setCode('');
      await refresh();
      toast.show(t('sec.enabled'));
    } catch (err) { toast.error(err); }
  };
  const disable = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await post('/me/totp/disable', { password });
      setPassword('');
      await refresh();
      toast.show(t('sec.disabled'));
    } catch (err) { toast.error(err); }
  };

  return (
    <Panel title={t('sec.twoFactor')} right={<span className={'tag ' + (on ? 'up' : '')}>{on ? t('sec.on') : t('sec.off')}</span>} flush={false}>
      <p style={{ marginTop: 0 }}>{t('sec.twoFactorHint')}</p>
      {on ? (
        <form onSubmit={disable}>
          <label htmlFor="tf-pw">{t('sec.disableHint')}</label>
          <input id="tf-pw" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          <div className="actions"><button className="ghost danger">{t('sec.disable')}</button></div>
        </form>
      ) : setup ? (
        <form onSubmit={enable}>
          <p className="note">{t('sec.scan')}</p>
          <div className="qr">
            {qr && <img src={qr} alt="QR" />}
            <div><div className="dim">{t('sec.key')}</div><div className="key">{setup.secret.match(/.{1,4}/g)?.join(' ')}</div></div>
          </div>
          <label htmlFor="tf-code">{t('sec.code')}</label>
          <input id="tf-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" required value={code} onChange={(e) => setCode(e.target.value)} />
          <div className="actions">
            <button>{t('sec.confirm')}</button>
            <button type="button" className="ghost" onClick={() => setSetup(null)}>{t('common.cancel')}</button>
          </div>
        </form>
      ) : (
        <div className="actions"><button onClick={() => void start()}>{t('sec.enable')}</button></div>
      )}
    </Panel>
  );
}

/** Коротко о браузере из User-Agent: «Firefox · Linux». */
function browserOf(ua: string): string {
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '';
  const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return [b, os].filter(Boolean).join(' · ') || ua.slice(0, 60) || '—';
}

function Sessions() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ['my-sessions'], queryFn: () => get<{ sessions: SessionRow[] }>('/me/sessions') });
  const close = async (id: string) => {
    try { await del('/me/sessions/' + id); toast.show(t('sess.closed')); } catch (e) { toast.error(e); }
    await qc.invalidateQueries({ queryKey: ['my-sessions'] });
  };
  const closeOthers = async () => {
    try { const r = await del<{ closed: number }>('/me/sessions/others'); toast.show(t('sess.closedN', { n: r.closed })); } catch (e) { toast.error(e); }
    await qc.invalidateQueries({ queryKey: ['my-sessions'] });
  };
  const list = data?.sessions ?? [];
  return (
    <Panel title={t('sess.title')} right={list.length} flush={false}>
      <Table heads={[t('sess.device'), t('sess.address'), t('sess.since'), t('sess.lastSeen'), '']}>
        {list.map((s) => (
          <tr key={s.id}>
            <td>{browserOf(s.user_agent)}{s.current && <> <span className="tag up">{t('sess.current')}</span></>}</td>
            <td className="mono dim">{s.address || '—'}</td>
            <td className="mono dim">{s.created_at}</td>
            <td className="mono dim">{s.last_seen}</td>
            <td className="num">{!s.current && <button className="ghost small" onClick={() => void close(s.id)}>{t('sess.close')}</button>}</td>
          </tr>
        ))}
      </Table>
      {list.length > 1 && <div className="actions"><button className="ghost" onClick={() => void closeOthers()}>{t('sess.closeOthers')}</button></div>}
      <p className="note">{t('sess.hint')}</p>
    </Panel>
  );
}

function TelegramProfile() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [code, setCode] = useState('');
  const { data } = useQuery({ queryKey: ['telegram-profile'], queryFn: () => get<{ configured: boolean; linked: boolean }>('/me/telegram'), refetchInterval: 5000 });
  const link = async () => {
    try { setCode((await post<{ code: string }>('/me/telegram')).code); } catch (e) { toast.error(e); }
  };
  const unlink = async () => {
    try { await del('/me/telegram'); setCode(''); await qc.invalidateQueries({ queryKey: ['telegram-profile'] }); } catch (e) { toast.error(e); }
  };
  if (!data?.configured) return null;
  return <Panel title={t('tg.title')} flush={false}>
    <p>{t(data.linked ? 'tg.linked' : 'tg.hint')}</p>
    {data.linked ? <button className="ghost" onClick={() => void unlink()}>{t('tg.unlink')}</button>
      : <><button onClick={() => void link()}>{t('tg.link')}</button>{code && <p><code>{code}</code><br />{t('tg.expires')}</p>}</>}
  </Panel>;
}

export function ProfilePage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  if (!user) return null;
  return (
    <div>
      <PageHead title={t('sec.profile')} extra={<span className="dim mono">{user.username} · {user.email ?? '—'} · {t('role.' + user.role)}</span>} />
      {user.must_enroll_2fa && <p className="banner warn">{t('sess.mustEnroll')}</p>}
      <div className="grid g2">
        <PasswordForm />
        <TwoFactor />
      </div>
      <div style={{ marginTop: 16 }}><Sessions /></div>
      {!user.must_enroll_2fa && <div style={{ marginTop: 16 }}><TelegramProfile /></div>}
    </div>
  );
}
