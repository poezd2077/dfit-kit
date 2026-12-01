import { lazy, Suspense } from 'react';
import { Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useAuth } from './auth';
import { LANGUAGES, setLanguage } from './i18n';
import { NotificationBell } from './Notifications';
import { SearchBox } from './SearchBox';
import { ErrorBoundary, Loading } from './ui';
import { isAdmin, isStaff } from './util';
const LoginPage = lazy(() => import('./pages/Login').then((m) => ({ default: m.LoginPage })));
const DashboardPage = lazy(() => import('./pages/Dashboard').then((m) => ({ default: m.DashboardPage })));
const IncidentsPage = lazy(() => import('./pages/Incidents').then((m) => ({ default: m.IncidentsPage })));
const IncidentPage = lazy(() => import('./pages/Incident').then((m) => ({ default: m.IncidentPage })));
const IndicatorPage = lazy(() => import('./pages/Indicator').then((m) => ({ default: m.IndicatorPage })));
const RequestsPage = lazy(() => import('./pages/Requests').then((m) => ({ default: m.RequestsPage })));
const FindingsPage = lazy(() => import('./pages/Findings').then((m) => ({ default: m.FindingsPage })));
const ServicesPage = lazy(() => import('./pages/Admin').then((m) => ({ default: m.ServicesPage })));
const UsersPage = lazy(() => import('./pages/Admin').then((m) => ({ default: m.UsersPage })));
const AuditPage = lazy(() => import('./pages/Admin').then((m) => ({ default: m.AuditPage })));
const NetworksPage = lazy(() => import('./pages/Networks').then((m) => ({ default: m.NetworksPage })));
const ProfilePage = lazy(() => import('./pages/Profile').then((m) => ({ default: m.ProfilePage })));

// Граф на весь экран тянет Sigma.js — грузим его только когда он нужен.
const GraphPage = lazy(() => import('./pages/Graph'));
const NetworkPage = lazy(() => import('./pages/Network'));

function LanguageSelect() {
  const { t, i18n } = useTranslation();
  return (
    <select className="lang" aria-label={t('common.language')} value={i18n.language} onChange={(e) => setLanguage(e.target.value)}>
      {LANGUAGES.map((l) => <option key={l.code} value={l.code}>{l.label}</option>)}
    </select>
  );
}

function Header() {
  const { user, logout } = useAuth();
  const { t } = useTranslation();
  if (!user) return null;
  const staff = isStaff(user.role);
  // Сети, граф и поиск раскрывают номера и адреса, поэтому обычному пользователю их нет.
  const links: [string, string][] = [['/', t('nav.dashboard')], ['/incidents', t('nav.incidents')], ['/requests', t('nav.requests')]];
  if (user.must_enroll_2fa) links.length = 0;
  if (staff && !user.must_enroll_2fa) links.push(['/findings', t('nav.findings')], ['/networks', t('nav.networks')], ['/graph', t('nav.graph')]);
  if (isAdmin(user.role) && !user.must_enroll_2fa) links.push(['/services', t('nav.services')], ['/users', t('nav.users')], ['/audit', t('nav.audit')]);
  return (
    <header id="top">
      <Link className="brand" to="/"><span className="mark">◆</span>TIP</Link>
      {staff && !user.must_enroll_2fa ? <SearchBox /> : <span className="search" />}
      <nav aria-label="Разделы">
        {links.map(([to, text]) => (
          <NavLink key={to} to={to} end={to === '/'} className={({ isActive }) => (isActive ? 'on' : undefined)}>{text}</NavLink>
        ))}
      </nav>
      <div className="who">
        <NotificationBell />
        <Link className="me" to="/profile" title={t('sec.profile')}>{user.username} · {t('role.' + user.role)}</Link>
        <LanguageSelect />
        <button className="ghost" onClick={() => void logout()}>{t('common.logout')}</button>
      </div>
    </header>
  );
}

function AppContent() {
  const { user, ready } = useAuth();
  const { pathname } = useLocation();
  if (!ready) return <main><Loading /></main>;
  if (!user) {
    return (
      <>
        <div className="lang-corner"><LanguageSelect /></div>
        <main>
          <Routes>
            <Route path="/register" element={<LoginPage mode="register" />} />
            <Route path="*" element={<LoginPage mode="login" />} />
          </Routes>
        </main>
      </>
    );
  }
  // Для этой роли обязателен двухфакторный вход: пока он не включён — только профиль.
  if (user.must_enroll_2fa) {
    return (
      <>
        <Header />
        <main><Routes><Route path="*" element={<ProfilePage />} /></Routes></main>
      </>
    );
  }
  const admin = isAdmin(user.role);
  const staff = isStaff(user.role);
  return (
    <>
      <Header />
      <main className={pathname === '/graph' ? 'wide' : undefined}>
        <ErrorBoundary resetKey={pathname}>
        <Suspense fallback={<Loading />}>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/incidents" element={<IncidentsPage />} />
            <Route path="/incidents/:id" element={<IncidentPage />} />
            <Route path="/requests" element={<RequestsPage />} />
            <Route path="/profile" element={<ProfilePage />} />
            {staff && <Route path="/indicator/:type/*" element={<IndicatorPage />} />}
            {staff && <Route path="/graph" element={<GraphPage />} />}
            {staff && <Route path="/findings" element={<FindingsPage />} />}
            {staff && <Route path="/networks" element={<NetworksPage />} />}
            {staff && <Route path="/networks/:id" element={<NetworkPage />} />}
            {admin && <Route path="/services" element={<ServicesPage />} />}
            {admin && <Route path="/users" element={<UsersPage />} />}
            {admin && <Route path="/audit" element={<AuditPage />} />}
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
        </ErrorBoundary>
      </main>
    </>
  );
}

export function App() {
  return <Suspense fallback={<main><Loading /></main>}><AppContent /></Suspense>;
}
