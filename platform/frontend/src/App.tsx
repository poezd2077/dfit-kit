import { lazy, Suspense } from 'react';
import { Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { useAuth } from './auth';
import { LANGUAGES, setLanguage } from './i18n';
import { NotificationBell } from './Notifications';
import { SearchBox } from './SearchBox';
import { ErrorBoundary, Loading } from './ui';
import { can, home } from './permissions';
import BrandLogo from './BrandLogo';
const LoginPage = lazy(() => import('./pages/Login').then((m) => ({ default: m.LoginPage })));
const DashboardPage = lazy(() => import('./pages/Dashboard').then((m) => ({ default: m.DashboardPage })));
const IncidentsPage = lazy(() => import('./pages/Incidents').then((m) => ({ default: m.IncidentsPage })));
const IncidentPage = lazy(() => import('./pages/Incident').then((m) => ({ default: m.IncidentPage })));
const IndicatorPage = lazy(() => import('./pages/Indicator').then((m) => ({ default: m.IndicatorPage })));
const RequestsPage = lazy(() => import('./pages/Requests').then((m) => ({ default: m.RequestsPage })));
const FindingsPage = lazy(() => import('./pages/Findings').then((m) => ({ default: m.FindingsPage })));
const ServicesPage = lazy(() => import('./pages/ServiceManagement').then((m) => ({ default: m.default })));
const SettingsPage = lazy(() => import('./pages/Admin').then((m) => ({ default: m.SettingsPage })));
const AssistantPage = lazy(() => import('./pages/Assistant'));
const UsersPage = lazy(() => import('./pages/Admin').then((m) => ({ default: m.UsersPage })));
const AuditPage = lazy(() => import('./pages/Admin').then((m) => ({ default: m.AuditPage })));
const NetworksPage = lazy(() => import('./pages/Networks').then((m) => ({ default: m.NetworksPage })));
const JobsPage = lazy(() => import('./pages/Jobs'));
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

// Лёгкие локальные пиктограммы: без библиотеки и дополнительных сетевых запросов.
function NavIcon({ path }: { path: string }) {
  const shapes: Record<string, string> = {
    '/': 'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    '/incidents': 'M4 4h6l2 3h8v13H4z M8 12h8 M8 16h5',
    '/requests': 'M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h4',
    '/findings': 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14 M15 15l6 6 M7 10h6 M10 7v6',
    '/networks': 'M12 4v6 M5 18l7-8 7 8 M9 4a3 3 0 1 0 6 0 3 3 0 0 0-6 0 M2 20h6v-5H2z M16 20h6v-5h-6z',
    '/graph': 'M5 5l14 3-4 12L5 5l-2 12 12 3 M3 17L19 8 M3 3h4v4H3z M17 6h4v4h-4z M13 18h4v4h-4z',
    '/jobs': 'M4 5h16v16H4z M8 3v4 M16 3v4 M4 10h16 M8 14h3 M14 14h2 M8 17h3',
    '/services': 'M4 3h16v7H4z M4 14h16v7H4z M8 6v1 M8 17v1 M12 6h5 M12 17h5',
    '/users': 'M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8 M2 21v-3a7 7 0 0 1 14 0v3 M17 4a4 4 0 0 1 0 7 M19 14a6 6 0 0 1 3 7',
    '/audit': 'M5 3h14v18H5z M9 7h6 M9 11h6 M9 15h3',
    '/settings': 'M4 6h16 M4 12h16 M4 18h16 M8 3v6 M16 9v6 M10 15v6',
    '/assistant': 'M4 4h16v12H9l-5 5z M8 8h8 M8 12h5',
  };
  return <svg className="nav-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={shapes[path] ?? shapes['/']} /></svg>;
}

function Header() {
  const { user, logout } = useAuth();
  const { t } = useTranslation();
  const { pathname } = useLocation();
  if (!user) return null;
  const links = [
    { permission: 'dashboard.view', path: '/', label: t('nav.dashboard'), group: 'workspace' },
    { permission: 'incidents.view', path: '/incidents', label: t('nav.incidents'), group: 'workspace' },
    { permission: 'requests.view', path: '/requests', label: t('nav.requests'), group: 'workspace' },
    { permission: 'findings.view', path: '/findings', label: t('nav.findings'), group: 'workspace' },
    { permission: 'networks.view', path: '/networks', label: t('nav.networks'), group: 'analysis' },
    { permission: 'networks.view', path: '/graph', label: t('nav.graph'), group: 'analysis' },
    { permission: 'jobs.view', path: '/jobs', label: t('jobs.title'), group: 'analysis' },
    { permission: 'assistant.use', path: '/assistant', label: t('assistant.title'), group: 'analysis' },
    { permission: 'services.view', path: '/services', label: t('nav.services'), group: 'management' },
    { permission: 'settings.view', path: '/settings', label: t('settings.title'), group: 'management' },
    { permission: 'users.view', path: '/users', label: t('nav.users'), group: 'management' },
    { permission: 'audit.view', path: '/audit', label: t('nav.audit'), group: 'management' },
  ].filter((x) => !user.must_enroll_2fa && can(user, x.permission));
  const current = links.find((x) => x.path === '/' ? pathname === '/' : pathname.startsWith(x.path))?.label ?? t('sec.profile');
  return <>
    <a className="skip-link" href="#workspace" onClick={(event) => { event.preventDefault(); document.getElementById('workspace')?.focus(); }}>{t('shell.skip')}</a>
    <aside className="app-sidebar">
      <Link className="brand" to={home(user)}><BrandLogo /><small>{t('shell.platform')}</small></Link>
      <nav className="app-nav" aria-label={t('shell.sections')}>
        {['workspace', 'analysis', 'management'].map((group) => {
          const items = links.filter((x) => x.group === group);
          return items.length ? <div className="nav-group" key={group}>
            <div className="nav-group-label">{t('shell.' + group)}</div>
            {items.map(({ path, label }) => <NavLink key={path} to={path} end={path === '/'} className={({ isActive }) => isActive ? 'on' : undefined}><NavIcon path={path} /><span>{label}</span></NavLink>)}
          </div> : null;
        })}
      </nav>
      <Link className="sidebar-profile" to="/profile" aria-label={t('sec.profile')} title={user.username}><span className="avatar" aria-hidden="true">{user.username.slice(0, 2).toUpperCase()}</span><span className="profile-text"><strong>{user.username}</strong><small>{user.custom_role?.name ?? t('role.' + user.role)}</small></span><span aria-hidden="true">↗</span></Link>
    </aside>
    <header id="top" className="app-topbar">
      <div className="workspace-context"><span>{t('shell.workspace')}</span><strong>{current}</strong></div>
      {can(user, 'search.view') && !user.must_enroll_2fa ? <SearchBox /> : <span className="topbar-spacer" />}
      <div className="who"><NotificationBell /><LanguageSelect /><button className="ghost logout-button" onClick={() => void logout()}>{t('common.logout')}</button></div>
    </header>
  </>;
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
        <main id="workspace" tabIndex={-1} className="app-main"><Routes><Route path="*" element={<ProfilePage />} /></Routes></main>
      </>
    );
  }
  return (
    <>
      <Header />
      <main id="workspace" tabIndex={-1} className={'app-main' + (pathname === '/graph' ? ' wide' : '')}>
        <ErrorBoundary resetKey={pathname}>
        <Suspense fallback={<Loading />}>
          <Routes>
            {can(user, 'dashboard.view') && <Route path="/" element={<DashboardPage />} />}
            {can(user, 'settings.view') && <Route path="/settings" element={<SettingsPage />} />}
            {can(user, 'assistant.use') && <Route path="/assistant" element={<AssistantPage />} />}
            {can(user, 'jobs.view') && <Route path="/jobs" element={<JobsPage />} />}
            {can(user, 'incidents.view') && <Route path="/incidents" element={<IncidentsPage />} />}
            {can(user, 'incidents.view') && <Route path="/incidents/:id" element={<IncidentPage />} />}
            {can(user, 'requests.view') && <Route path="/requests" element={<RequestsPage />} />}
            <Route path="/profile" element={<ProfilePage />} />
            {can(user, 'indicators.view') && can(user,'data.personal') && <Route path="/indicator/:type/*" element={<IndicatorPage />} />}
            {can(user, 'networks.view') && <Route path="/graph" element={<GraphPage />} />}
            {can(user, 'findings.view') && <Route path="/findings" element={<FindingsPage />} />}
            {can(user, 'networks.view') && <Route path="/networks" element={<NetworksPage />} />}
            {can(user, 'networks.view') && <Route path="/networks/:id" element={<NetworkPage />} />}
            {can(user, 'services.view') && <Route path="/services" element={<ServicesPage />} />}
            {can(user, 'users.view') && <Route path="/users" element={<UsersPage />} />}
            {can(user, 'audit.view') && <Route path="/audit" element={<AuditPage />} />}
            <Route path="*" element={<Navigate to={home(user)} replace />} />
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
