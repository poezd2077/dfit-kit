import { useEffect, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import QRCode from 'qrcode';
import { post } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import { PageHead, Panel } from '../ui';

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

export function ProfilePage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  if (!user) return null;
  return (
    <div>
      <PageHead title={t('sec.profile')} extra={<span className="dim mono">{user.username} · {user.email ?? '—'} · {t('role.' + user.role)}</span>} />
      <div className="grid g2">
        <PasswordForm />
        <TwoFactor />
      </div>
    </div>
  );
}
