import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';

export function LoginPage({ mode }: { mode: 'login' | 'register' }) {
  const isLogin = mode === 'login';
  const { t } = useTranslation();
  const auth = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState('');
  const [needCode, setNeedCode] = useState(false);
  const [remember, setRemember] = useState(true);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      if (isLogin) await auth.login(username, password, code, remember);
      else await auth.register(username, email, password);
      navigate('/', { replace: true });
    } catch (err) {
      // Пароль верный, но включён двухфакторный вход: показываем поле для кода.
      if (err instanceof ApiError && err.code === 'totp_required') setNeedCode(true);
      else toast.error(err);
    } finally { setBusy(false); }
  };

  return (
    <div className="auth">
      <div className="logo"><span className="mark">◆ </span>TIP</div>
      <div className="sub">{t('brand.sub')}</div>
      <form className="panel" onSubmit={submit}>
        <div className="ph">{isLogin ? t('auth.login') : t('auth.register')}</div>
        <div className="pb">
          <label htmlFor="u">{isLogin ? t('auth.usernameOrEmail') : t('auth.username')}</label>
          <input id="u" autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} />
          {!isLogin && (
            <>
              <label htmlFor="m">{t('auth.email')}</label>
              <input id="m" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </>
          )}
          <label htmlFor="p">{isLogin ? t('auth.password') : t('auth.passwordHint')}</label>
          <input id="p" type="password" autoComplete={isLogin ? 'current-password' : 'new-password'} required
            value={password} onChange={(e) => setPassword(e.target.value)} />
          {isLogin && needCode && (
            <>
              <label htmlFor="c">{t('sec.code')}</label>
              <input id="c" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9 ]{6,7}" required autoFocus
                aria-describedby="c-hint" value={code} onChange={(e) => setCode(e.target.value)} />
              <p className="note" id="c-hint">{t('sec.codeHint')}</p>
            </>
          )}
          {isLogin && (
            <label className="check" style={{ marginTop: 10 }}>
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> {t('auth.remember')}
            </label>
          )}
          <div className="actions"><button disabled={busy}>{isLogin ? t('auth.signIn') : t('auth.signUp')}</button></div>
        </div>
      </form>
      <div className="switch">
        {isLogin ? <Link to="/register">{t('auth.toRegister')}</Link> : <Link to="/login">{t('auth.toLogin')}</Link>}
      </div>
      {!isLogin && <p className="note" style={{ textAlign: 'center' }}>{t('auth.note')}</p>}
    </div>
  );
}
