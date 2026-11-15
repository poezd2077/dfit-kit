'use strict';
const API = '/api/v1';
const TYPES = { phone: 'Телефон', domain: 'Домен', url: 'Ссылка', email: 'Почта', other: 'Другое' };
const REASONS = { exact: 'точное совпадение', similar_domain: 'похожий домен', same_host: 'тот же сайт' };
const ROLES = { admin: 'администратор', investigator: 'следователь', user: 'пользователь' };
const REQ = { pending: 'на рассмотрении', accepted: 'принята', rejected: 'отклонена' };
let user = null;
let activeGraph = null;
const $ = (s) => document.querySelector(s);
const token = () => sessionStorage.getItem('tip_token');

// Создание элементов без innerHTML: данные пользователей попадают только в текст.
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid != null && kid !== false) el.append(kid);
  return el;
}

async function api(method, path, body) {
  const headers = {};
  if (token()) headers.Authorization = 'Bearer ' + token();
  if (body) headers['Content-Type'] = 'application/json';
  let res, data;
  try {
    res = await fetch(API + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    data = await res.json();
  } catch (e) {
    throw new Error('Ядро не отвечает');
  }
  if (res.status === 401 && user) { signOut(); throw new Error('Сессия истекла, войдите снова'); }
  if (!data.success) throw new Error(data.error ? data.error.message : 'Ошибка ' + res.status);
  return data;
}

let toastTimer;
function toast(msg, isErr) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'show' + (isErr ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = ''), 3500);
}
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message, true); } };

function signOut() {
  sessionStorage.removeItem('tip_token');
  user = null;
  location.hash = '';
  render();
}

// ---------- общие кусочки ----------

const indHref = (type, value) => '#/indicator/' + type + '/' + encodeURIComponent(value);
const incHref = (id) => '#/incidents/' + id;
const statusTag = (s) => h('span', { class: 'tag ' + s }, s === 'open' ? 'открыт' : 'закрыт');
const typeTag = (t) => h('span', { class: 'tag ' + t }, TYPES[t] || t);
const serviceTag = (s) => h('span', { class: 'tag ' + (s === 'up' ? 'up' : s === 'down' ? 'down' : '') },
  s === 'up' ? 'работает' : s === 'down' ? 'не отвечает' : 'не проверялся');
const panel = (title, body, right, flush = true) =>
  h('section', { class: 'panel' },
    h('div', { class: 'ph' }, title, right && h('span', { class: 'r' }, right)),
    h('div', { class: 'pb' + (flush ? ' flush' : '') }, body));
const table = (heads, rows) =>
  h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, heads.map((t) => h('th', typeof t === 'string' ? null : t[1], typeof t === 'string' ? t : t[0])))),
    h('tbody', null, rows)));
const isStaff = () => user && (user.role === 'admin' || user.role === 'investigator');
const isAdmin = () => user && user.role === 'admin';
const reqTag = (st) => h('span', { class: 'tag ' + (st === 'pending' ? 'open' : st === 'accepted' ? 'up' : 'down') }, REQ[st] || st);
const openNode = (n) => { location.hash = n.kind === 'incident' ? incHref(n.ref) : indHref(n.type, n.label); };

// Часть графа вокруг узла: соседи на `depth` шагов.
function around(data, startId, depth) {
  const next = new Map();
  const link = (a, b) => { if (!next.has(a)) next.set(a, []); next.get(a).push(b); };
  for (const e of data.edges) { link(e.source, e.target); link(e.target, e.source); }
  const seen = new Set([startId]);
  let front = [startId];
  for (let d = 0; d < depth; d++) {
    const nf = [];
    for (const id of front) for (const o of next.get(id) || []) if (!seen.has(o)) { seen.add(o); nf.push(o); }
    front = nf;
  }
  return {
    nodes: data.nodes.filter((n) => seen.has(n.id)),
    edges: data.edges.filter((e) => seen.has(e.source) && seen.has(e.target)),
  };
}

function viz(data, size, focus, withTools) {
  const box = h('div', { class: 'viz ' + size });
  if (!data.nodes.length) {
    box.append(h('div', { class: 'blank' }, 'Пока нечего показывать: нет инцидентов с индикаторами.'));
    return box;
  }
  box.append(
    h('div', { class: 'hint' }, 'колесо — масштаб · перетаскивание — сдвиг · клик — открыть'),
    h('div', { class: 'legend' },
      h('span', null, h('i', { class: 'sq' }), 'инцидент'),
      Object.entries(TYPES).map(([k, v]) => h('span', null, h('i', { style: 'background:' + TipGraph.COLORS[k] }), v.toLowerCase())),
      h('span', null, h('i', { style: 'background:transparent;border:1px solid #ff5f57' }), 'общий для нескольких')));
  // Монтируем после вставки в страницу: графу нужны реальные размеры.
  requestAnimationFrame(() => {
    if (!box.isConnected) return;
    const g = TipGraph.mount(box, data, { onOpen: openNode, focus });
    activeGraph = g;
    if (withTools) box.append(h('div', { class: 'tools' }, h('button', { class: 'ghost', onclick: () => g.fit() }, 'По размеру')));
  });
  return box;
}

// ---------- вход ----------

function authView(mode) {
  const isLogin = mode !== 'register';
  const name = h('input', { id: 'u', autocomplete: 'username', required: true });
  const mail = h('input', { id: 'm', type: 'email', autocomplete: 'email', required: true });
  const pass = h('input', { id: 'p', type: 'password', autocomplete: isLogin ? 'current-password' : 'new-password', required: true });
  const submit = guard(async (e) => {
    e.preventDefault();
    const creds = { username: name.value, password: pass.value };
    if (!isLogin) await api('POST', '/auth/register', { ...creds, email: mail.value });
    const r = await api('POST', '/auth/login', creds);
    sessionStorage.setItem('tip_token', r.token);
    user = r.user;
    location.hash = '#/';
    render();
  });
  return h('div', { class: 'auth' },
    h('div', { class: 'logo' }, h('span', { class: 'mark' }, '◆ '), 'TIP'),
    h('div', { class: 'sub' }, 'Threat Intelligence Platform'),
    h('form', { class: 'panel', onsubmit: submit },
      h('div', { class: 'ph' }, isLogin ? 'Вход' : 'Новая учётная запись'),
      h('div', { class: 'pb' },
        h('label', { for: 'u' }, isLogin ? 'Логин или почта' : 'Логин'), name,
        !isLogin && [h('label', { for: 'm' }, 'Почта'), mail],
        h('label', { for: 'p' }, 'Пароль' + (isLogin ? '' : ' · не короче 8 символов')), pass,
        h('div', { class: 'actions' }, h('button', null, isLogin ? 'Войти' : 'Зарегистрироваться')))),
    h('div', { class: 'switch' }, isLogin
      ? h('a', { href: '#/register' }, 'Создать учётную запись')
      : h('a', { href: '#/login' }, 'У меня уже есть учётная запись')),
    !isLogin && h('p', { class: 'note', style: 'text-align:center' },
      'Новая учётная запись получает роль «пользователь»: можно смотреть инциденты и подавать заявки. Роль следователя выдаёт администратор.'));
}

// ---------- панель ----------

async function dashboardView() {
  const [st, inc, side, g] = await Promise.all([
    api('GET', '/stats'), api('GET', '/incidents'),
    isAdmin() ? api('GET', '/services') : api('GET', '/requests'),
    api('GET', '/graph'),
  ]);
  const stat = (k, v, s) => h('div', { class: 'stat' }, h('div', { class: 'k' }, k), h('div', { class: 'v' }, String(v)), h('div', { class: 's' }, s));
  const recent = inc.incidents.slice(0, 8);
  const svcNote = !st.services ? 'не подключены' : st.services_up === st.services ? 'все работают' : 'есть недоступные';
  const sidePanel = isAdmin()
    ? panel('Сервисы',
        side.services.length
          ? table(['Сервис', 'Адрес', 'Состояние'], side.services.map((s) => h('tr', null,
              h('td', null, h('span', { class: 'dot ' + s.status }), s.name),
              h('td', { class: 'mono dim' }, s.url),
              h('td', null, serviceTag(s.status)))))
          : h('div', { class: 'empty' }, 'Микросервисы не подключены. Ядро работает само.'),
        h('a', { href: '#/services' }, 'реестр →'))
    : panel(isStaff() ? 'Заявки' : 'Мои заявки',
        side.requests.length
          ? table(['#', 'Заявка', 'Состояние'], side.requests.slice(0, 6).map((r) =>
              h('tr', { class: 'click', onclick: () => (location.hash = '#/requests') },
                h('td', { class: 'mono dim' }, String(r.id)),
                h('td', { class: 'wrap' }, r.title),
                h('td', null, reqTag(r.status)))))
          : h('div', { class: 'empty' }, isStaff() ? 'Заявок пока нет.' : ['Вы ещё не подавали заявок. ', h('a', { href: '#/requests' }, 'Подать заявку')]),
        h('a', { href: '#/requests' }, 'все →'));
  return h('div', null,
    h('div', { class: 'stats' },
      stat('Инциденты', st.incidents, 'открыто: ' + st.open),
      stat('Индикаторы', st.indicators, 'уникальных'),
      stat('Связи', st.links, 'пар инцидентов'),
      isAdmin()
        ? stat('Сервисы', st.services_up + '/' + st.services, svcNote)
        : stat('Заявки', st.pending_requests, isStaff() ? 'ждут рассмотрения' : 'ваших на рассмотрении')),
    h('div', { class: 'grid g23' },
      h('div', { class: 'grid' },
        panel('Последние инциденты',
          recent.length
            ? table(['#', 'Название', 'Статус', ['Связи', { class: 'num' }]], recent.map((i) =>
                h('tr', { class: 'click', onclick: () => (location.hash = incHref(i.id)) },
                  h('td', { class: 'mono dim' }, String(i.id)),
                  h('td', { class: 'wrap' }, h('a', { href: incHref(i.id) }, i.title)),
                  h('td', null, statusTag(i.status)),
                  h('td', { class: 'num' }, i.match_count ? h('span', { class: 'tag hit' }, String(i.match_count)) : h('span', { class: 'dim' }, '—')))))
            : h('div', { class: 'empty' }, 'Инцидентов пока нет.'),
          h('a', { href: '#/incidents' }, 'все →')),
        sidePanel),
      panel('Визуализатор', viz(g, 'mid'), h('a', { href: '#/graph' }, 'на весь экран →'))));
}

// ---------- инциденты ----------

function indicatorRow() {
  const type = h('select', { 'aria-label': 'Тип индикатора' }, Object.entries(TYPES).map(([k, v]) => h('option', { value: k }, v)));
  const value = h('input', { placeholder: '+7 777 123 45 67', 'aria-label': 'Значение индикатора' });
  const row = h('div', { class: 'row ind' }, h('div', { class: 'fit' }, type), value,
    h('button', { type: 'button', class: 'ghost fit', onclick: () => row.remove(), 'aria-label': 'Убрать индикатор' }, '✕'));
  row.read = () => ({ type: type.value, value: value.value });
  return row;
}

// Форма «название + описание + индикаторы»: общая для инцидента и заявки.
function caseForm(buttonText, onSubmit) {
  const title = h('input', { id: 't', required: true, maxlength: 200 });
  const desc = h('textarea', { id: 'd' });
  const inds = h('div', null, indicatorRow());
  const submit = guard(async (e) => {
    e.preventDefault();
    const indicators = [...inds.children].map((r) => r.read()).filter((i) => i.value.trim());
    await onSubmit({ title: title.value, description: desc.value, indicators });
  });
  return h('form', { onsubmit: submit },
    h('label', { for: 't' }, 'Название'), title,
    h('label', { for: 'd' }, 'Описание'), desc,
    h('label', null, 'Индикаторы: телефоны, сайты, почта'), inds,
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'ghost', onclick: () => inds.append(indicatorRow()) }, '+ индикатор'),
      h('button', null, buttonText)));
}

async function incidentsView() {
  const { incidents } = await api('GET', '/incidents');
  const list = panel('Все инциденты',
    incidents.length
      ? table(['#', 'Название', 'Статус', ['Индик.', { class: 'num' }], ['Связи', { class: 'num' }], 'Создан (UTC)', 'Автор'], incidents.map((i) =>
          h('tr', { class: 'click', onclick: () => (location.hash = incHref(i.id)) },
            h('td', { class: 'mono dim' }, String(i.id)),
            h('td', { class: 'wrap' }, h('a', { href: incHref(i.id) }, i.title)),
            h('td', null, statusTag(i.status)),
            h('td', { class: 'num' }, String(i.indicator_count)),
            h('td', { class: 'num' }, i.match_count ? h('span', { class: 'tag hit' }, String(i.match_count)) : h('span', { class: 'dim' }, '—')),
            h('td', { class: 'mono dim' }, i.created_at),
            h('td', { class: 'dim' }, i.created_by))))
      : h('div', { class: 'empty' }, 'Инцидентов пока нет.'));
  const side = isStaff()
    ? panel('Новый инцидент', caseForm('Создать', async (body) => {
        const r = await api('POST', '/incidents', body);
        toast('Инцидент #' + r.incident_id + ' создан');
        location.hash = incHref(r.incident_id);
      }), null, false)
    : panel('Сообщить о случае',
        [h('p', { style: 'margin-top:0' }, 'Инциденты заводит следователь. Если вы столкнулись с мошенничеством, подайте заявку — следователь рассмотрит её и создаст инцидент.'),
         h('a', { href: '#/requests' }, 'Подать заявку →')], null, false);
  return h('div', null,
    h('div', { class: 'head' }, h('h1', null, 'Инциденты'), h('span', { class: 'dim mono' }, String(incidents.length))),
    h('div', { class: 'grid g23' }, side, list));
}

async function incidentView(id) {
  const [{ incident: inc, indicators, matches, matches_source: source }, g] = await Promise.all([
    api('GET', '/incidents/' + id), api('GET', '/graph'),
  ]);
  const staff = isStaff();
  const patch = (body) => guard(async () => { await api('PATCH', '/incidents/' + id, body); render(); })();
  const row = indicatorRow();
  const add = guard(async (e) => {
    e.preventDefault();
    await api('POST', '/incidents/' + id + '/indicators', row.read());
    render();
  });
  const removeIndicator = (i) => guard(async () => {
    await api('DELETE', '/incidents/' + id + '/indicators/' + i.id);
    render();
  });
  const remove = guard(async () => {
    if (!confirm('Удалить инцидент #' + id + ' со всеми индикаторами? Вернуть его будет нельзя.')) return;
    await api('DELETE', '/incidents/' + id);
    toast('Инцидент #' + id + ' удалён');
    location.hash = '#/incidents';
  });

  // Правка названия и описания прямо на странице.
  const titleIn = h('input', { id: 'et', value: inc.title, maxlength: 200, required: true });
  const descIn = h('textarea', { id: 'ed' }, inc.description);
  const editor = h('form', { hidden: true, onsubmit: (e) => { e.preventDefault(); patch({ title: titleIn.value, description: descIn.value }); } },
    h('label', { for: 'et' }, 'Название'), titleIn,
    h('label', { for: 'ed' }, 'Описание'), descIn,
    h('div', { class: 'actions' }, h('button', null, 'Сохранить'),
      h('button', { type: 'button', class: 'ghost', onclick: () => { editor.hidden = true; shown.hidden = false; } }, 'Отмена')));
  const shown = h('div', { class: 'wrap' }, inc.description || h('span', { class: 'dim' }, 'Без описания'));

  const heads = staff ? ['Тип', 'Значение', 'SHA-256', ''] : ['Тип', 'Значение', 'SHA-256'];
  return h('div', null,
    h('div', { class: 'crumb' }, h('a', { href: '#/incidents' }, 'ИНЦИДЕНТЫ'), ' / #' + inc.id),
    h('div', { class: 'head' },
      h('h1', { class: 'wrap' }, inc.title), statusTag(inc.status),
      h('span', { class: 'dim mono' }, inc.created_at + ' UTC · ' + inc.created_by),
      inc.request_id && h('a', { class: 'tag', href: '#/requests' }, 'по заявке #' + inc.request_id),
      staff && h('span', { style: 'margin-left:auto;display:flex;gap:6px;flex-wrap:wrap' },
        h('button', { class: 'ghost', onclick: () => { editor.hidden = false; shown.hidden = true; titleIn.focus(); } }, 'Править'),
        h('button', { class: 'ghost', onclick: () => patch({ status: inc.status === 'open' ? 'closed' : 'open' }) }, inc.status === 'open' ? 'Закрыть' : 'Открыть снова'),
        isAdmin() && h('button', { class: 'ghost danger', onclick: remove }, 'Удалить'))),
    h('div', { class: 'grid g2' },
      h('div', { class: 'grid' },
        panel('Описание', [shown, editor], null, false),
        panel('Индикаторы',
          [indicators.length
            ? table(heads, indicators.map((i) => h('tr', null,
                h('td', null, typeTag(i.type)),
                h('td', { class: 'mono wrap' }, h('a', { href: indHref(i.type, i.value) }, i.value)),
                h('td', { class: 'mono dim', title: i.sha256 }, i.sha256.slice(0, 12) + '…'),
                staff && h('td', { class: 'num' }, h('button', { class: 'ghost', onclick: removeIndicator(i), 'aria-label': 'Убрать индикатор ' + i.value }, '✕')))))
            : h('div', { class: 'empty' }, 'Индикаторов нет.'),
          staff && h('form', { onsubmit: add, style: 'padding:12px;border-top:1px solid var(--line)' }, row,
            h('button', null, 'Добавить индикатор'))],
          String(indicators.length))),
      h('div', { class: 'grid' },
        panel('Возможные связи',
          [matches.length
            ? matches.map((m) => h('div', { class: 'match' },
                h('a', { href: incHref(m.incident_id) }, '#' + m.incident_id + ' · ' + m.title),
                h('span', { class: 'bar', title: 'уверенность' }, h('i', { style: 'width:' + Math.round(m.confidence * 100) + '%' })),
                h('span', { class: 'mono' }, Math.round(m.confidence * 100) + '%'),
                m.shared.map((s) => h('div', { class: 'dim' },
                  (REASONS[s.reason] || s.reason) + ': ',
                  h('a', { class: 'mono', href: indHref(s.type, s.value) }, s.value),
                  s.matched && s.matched !== s.value ? [' ↔ ', h('span', { class: 'mono' }, s.matched)] : null))))
            : h('div', { class: 'empty' }, 'Совпадений с другими инцидентами нет.'),
          h('p', { class: 'note', style: 'padding:0 12px 10px' },
            'Связь — это совпадение признаков, а не доказательство. Вывод делает следователь. ',
            source === 'search-service'
              ? 'Поиск выполнил Search Service.'
              : 'Search Service недоступен: показаны только точные совпадения.')],
          String(matches.length)),
        panel('Окружение на графе', viz(around(g, 'i:' + id, 3), 'small', 'i:' + id), h('a', { href: '#/graph' }, 'весь граф →')))));
}

// ---------- заявки ----------

async function requestsView() {
  const { requests } = await api('GET', '/requests');
  const staff = isStaff();
  const inds = (r) => r.indicators.length
    ? r.indicators.map((i) => h('div', null, typeTag(i.type), ' ', h('span', { class: 'mono wrap' }, i.value)))
    : h('span', { class: 'dim' }, '—');
  const accept = (r) => guard(async () => {
    const res = await api('POST', '/requests/' + r.id + '/accept');
    toast('Заявка #' + r.id + ' принята, создан инцидент #' + res.incident_id);
    location.hash = incHref(res.incident_id);
  });
  const reject = (r, input) => guard(async () => {
    await api('POST', '/requests/' + r.id + '/reject', { comment: input.value });
    toast('Заявка #' + r.id + ' отклонена');
    render();
  });
  const pending = requests.filter((r) => r.status === 'pending');
  const done = requests.filter((r) => r.status !== 'pending');

  const queue = panel(staff ? 'Ждут рассмотрения' : 'На рассмотрении',
    pending.length
      ? pending.map((r) => {
          const why = h('input', { placeholder: 'Причина отказа (необязательно)', 'aria-label': 'Причина отказа для заявки ' + r.id, maxlength: 1000 });
          return h('div', { class: 'req' },
            h('div', null, h('span', { class: 'mono dim' }, '#' + r.id + ' · '), h('b', { class: 'wrap' }, r.title), ' ', reqTag(r.status)),
            h('div', { class: 'dim mono' }, r.created_at + ' UTC · ' + r.author),
            r.description && h('p', { class: 'wrap' }, r.description),
            h('div', { class: 'inds' }, inds(r)),
            staff && h('div', { class: 'row', style: 'margin-top:10px' },
              h('button', { class: 'fit', onclick: accept(r) }, 'Принять'),
              why,
              h('button', { class: 'ghost fit', onclick: reject(r, why) }, 'Отклонить')));
        })
      : h('div', { class: 'empty' }, staff ? 'Новых заявок нет.' : 'У вас нет заявок на рассмотрении.'),
    String(pending.length));

  const history = panel('Рассмотренные',
    done.length
      ? table(['#', 'Заявка', 'Итог', 'Кто рассмотрел', staff ? 'Автор' : 'Комментарий'], done.map((r) => h('tr', null,
          h('td', { class: 'mono dim' }, String(r.id)),
          h('td', { class: 'wrap' }, r.title),
          h('td', null, reqTag(r.status), r.incident_id ? [' ', h('a', { href: incHref(r.incident_id) }, 'инцидент #' + r.incident_id)] : null,
            staff && r.comment ? h('div', { class: 'dim wrap' }, r.comment) : null),
          h('td', { class: 'dim' }, (r.reviewer || '—') + (r.reviewed_at ? ' · ' + r.reviewed_at : '')),
          h('td', { class: 'dim wrap' }, staff ? r.author : r.comment || '—'))))
      : h('div', { class: 'empty' }, 'Рассмотренных заявок пока нет.'),
    String(done.length));

  const form = panel('Подать заявку',
    [h('p', { class: 'note', style: 'margin:0 0 10px' }, 'Опишите случай и укажите всё, что знаете: номер, с которого звонили, адрес сайта, почту. Следователь рассмотрит заявку.'),
     caseForm('Отправить заявку', async (body) => {
       const r = await api('POST', '/requests', body);
       toast('Заявка #' + r.request_id + ' отправлена');
       render();
     })], null, false);

  return h('div', null,
    h('div', { class: 'head' }, h('h1', null, staff ? 'Заявки' : 'Мои заявки')),
    h('div', { class: 'grid g23' }, form, h('div', { class: 'grid' }, queue, history)));
}

// ---------- пользователи ----------

async function usersView() {
  const { users } = await api('GET', '/users');
  const change = (u, select) => guard(async () => {
    try {
      await api('PATCH', '/users/' + u.id, { role: select.value });
      toast(u.username + ': ' + ROLES[select.value]);
    } catch (e) { select.value = u.role; throw e; }
    u.role = select.value;
  });
  return h('div', null,
    h('div', { class: 'head' }, h('h1', null, 'Пользователи'), h('span', { class: 'dim mono' }, String(users.length))),
    panel('Учётные записи',
      table(['#', 'Логин', 'Почта', 'Роль', 'Создан (UTC)'], users.map((u) => {
        const select = h('select', { 'aria-label': 'Роль пользователя ' + u.username, disabled: u.id === user.id },
          Object.entries(ROLES).map(([k, v]) => h('option', { value: k, selected: k === u.role }, v)));
        select.addEventListener('change', change(u, select));
        return h('tr', null,
          h('td', { class: 'mono dim' }, String(u.id)),
          h('td', null, u.username, u.id === user.id ? h('span', { class: 'dim' }, ' (вы)') : null),
          h('td', { class: 'mono wrap' }, u.email || h('span', { class: 'dim' }, '—')),
          h('td', { style: 'min-width:170px' }, select),
          h('td', { class: 'mono dim' }, u.created_at));
      }))),
    h('p', { class: 'note' }, 'Администратор управляет всем, включая сервисы и роли. Следователь ведёт инциденты и рассматривает заявки. Пользователь смотрит инциденты и подаёт заявки. Свою роль изменить нельзя.'));
}

// ---------- индикатор ----------

async function indicatorView(type, value) {
  const [d, g] = await Promise.all([
    api('GET', '/indicator?type=' + encodeURIComponent(type) + '&value=' + encodeURIComponent(value)),
    api('GET', '/graph'),
  ]);
  const nodeId = 'x:' + type + ':' + value;
  return h('div', null,
    h('div', { class: 'crumb' }, 'ИНДИКАТОР / ' + (TYPES[type] || type).toUpperCase()),
    h('div', { class: 'head' },
      h('h1', { class: 'mono wrap' }, d.indicator.value), typeTag(type),
      d.incidents.length > 1 && h('span', { class: 'tag hit' }, 'в ' + d.incidents.length + ' инцидентах')),
    h('div', { class: 'grid g2' },
      h('div', { class: 'grid' },
        panel('Встречается в инцидентах',
          table(['#', 'Название', 'Статус', 'Создан (UTC)'], d.incidents.map((i) =>
            h('tr', { class: 'click', onclick: () => (location.hash = incHref(i.id)) },
              h('td', { class: 'mono dim' }, String(i.id)),
              h('td', { class: 'wrap' }, h('a', { href: incHref(i.id) }, i.title)),
              h('td', null, statusTag(i.status)),
              h('td', { class: 'mono dim' }, i.created_at)))),
          String(d.incidents.length)),
        panel('Встречается вместе с',
          d.related.length
            ? table(['Тип', 'Значение', ['Общих инцидентов', { class: 'num' }]], d.related.map((r) => h('tr', null,
                h('td', null, typeTag(r.type)),
                h('td', { class: 'mono wrap' }, h('a', { href: indHref(r.type, r.value) }, r.value)),
                h('td', { class: 'num' }, String(r.incidents)))))
            : h('div', { class: 'empty' }, 'Других индикаторов в этих инцидентах нет.'),
          String(d.related.length)),
        panel('Отпечаток SHA-256', h('div', { class: 'mono wrap dim' }, d.indicator.sha256), null, false)),
      panel('Окружение на графе', viz(around(g, nodeId, 2), 'mid', nodeId), h('a', { href: '#/graph' }, 'весь граф →'))));
}

// ---------- граф, сервисы, журнал ----------

async function graphView() {
  const g = await api('GET', '/graph');
  const box = viz(g, 'full', null, true);
  if (g.truncated) box.append(h('div', { class: 'hint', style: 'top:26px;color:var(--warn)' }, 'показаны только последние связи'));
  return box;
}

async function servicesView() {
  const { services } = await api('GET', '/services');
  const name = h('input', { id: 'sn', placeholder: 'graph-service', required: true });
  const url = h('input', { id: 'su', placeholder: 'http://127.0.0.1:8103', required: true });
  const add = guard(async (e) => {
    e.preventDefault();
    await api('POST', '/services', { name: name.value, url: url.value });
    render();
  });
  return h('div', null,
    h('div', { class: 'head' }, h('h1', null, 'Реестр сервисов')),
    h('div', { class: 'grid' },
      panel('Микросервисы',
        services.length
          ? table(['Сервис', 'Адрес', 'API', 'Состояние', 'Зарегистрирован (UTC)'], services.map((s) => h('tr', null,
              h('td', null, h('span', { class: 'dot ' + s.status }), s.name),
              h('td', { class: 'mono' }, s.url),
              h('td', { class: 'mono dim' }, s.api_version),
              h('td', null, serviceTag(s.status)),
              h('td', { class: 'mono dim' }, s.registered_at))))
          : h('div', { class: 'empty' }, 'Микросервисы ещё не подключены.')),
      h('p', { class: 'note' }, 'Сервисы регистрируются сами при запуске. Ядро проверяет их каждые 10 секунд; если сервис не отвечает, ядро работает без него.'),
      panel('Добавить вручную',
        h('form', { onsubmit: add },
          h('div', { class: 'row' },
            h('div', null, h('label', { for: 'sn' }, 'Имя'), name),
            h('div', null, h('label', { for: 'su' }, 'Адрес'), url),
            h('button', { class: 'fit' }, 'Добавить'))), null, false)));
}

async function auditView() {
  const { entries } = await api('GET', '/audit');
  return h('div', null,
    h('div', { class: 'head' }, h('h1', null, 'Журнал действий'), h('span', { class: 'dim mono' }, 'последние 100')),
    panel('События',
      table(['Время (UTC)', 'Пользователь', 'Действие', 'Детали'], entries.map((e) => h('tr', null,
        h('td', { class: 'mono dim' }, e.created_at), h('td', null, e.user),
        h('td', { class: 'mono' }, e.action), h('td', { class: 'wrap' }, e.details))))));
}

// ---------- поиск в шапке ----------

const q = $('#q');
const results = $('#results');
let searchTimer, searchSeq = 0, sel = -1;

function closeResults() { results.hidden = true; sel = -1; }
function moveSel(d) {
  const links = [...results.querySelectorAll('a')];
  if (!links.length) return;
  sel = (sel + d + links.length) % links.length;
  links.forEach((a, i) => a.classList.toggle('sel', i === sel));
  links[sel].scrollIntoView({ block: 'nearest' });
}
async function runSearch() {
  const text = q.value.trim();
  if (text.length < 2) return closeResults();
  const seq = ++searchSeq;
  let r;
  try { r = await api('GET', '/search?q=' + encodeURIComponent(text)); } catch (e) { return; }
  if (seq !== searchSeq) return;
  const kids = [];
  if (r.indicators.length) kids.push(h('div', { class: 'grp' }, 'Индикаторы'),
    r.indicators.map((i) => h('a', { href: indHref(i.type, i.value), role: 'option' }, typeTag(i.type), h('span', { class: 'mono wrap' }, i.value),
      h('span', { class: 'cnt' }, 'инцидентов: ' + i.incidents))));
  if (r.incidents.length) kids.push(h('div', { class: 'grp' }, 'Инциденты'),
    r.incidents.map((i) => h('a', { href: incHref(i.id), role: 'option' }, h('span', { class: 'mono dim' }, '#' + i.id), h('span', { class: 'wrap' }, i.title),
      h('span', { class: 'cnt' }, i.status === 'open' ? 'открыт' : 'закрыт'))));
  if (!kids.length) kids.push(h('div', { class: 'none' }, 'Ничего не найдено'));
  results.replaceChildren(...kids.flat(Infinity));
  results.hidden = false;
  sel = -1;
}
q.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(runSearch, 180); });
q.addEventListener('focus', () => { if (q.value.trim().length >= 2) runSearch(); });
q.addEventListener('keydown', (e) => {
  if (e.key === 'ArrowDown') { e.preventDefault(); moveSel(1); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); moveSel(-1); }
  else if (e.key === 'Escape') { closeResults(); q.blur(); }
  else if (e.key === 'Enter') {
    const links = results.querySelectorAll('a');
    const a = links[sel >= 0 ? sel : 0];
    if (a && !results.hidden) { location.hash = a.getAttribute('href'); closeResults(); q.blur(); }
  }
});
results.addEventListener('click', (e) => { if (e.target.closest('a')) closeResults(); });
document.addEventListener('click', (e) => { if (!e.target.closest('.search')) closeResults(); });
document.addEventListener('keydown', (e) => {
  if (e.key === '/' && user && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) { e.preventDefault(); q.focus(); q.select(); }
});

// ---------- маршруты ----------

async function render() {
  const app = $('#app');
  const hash = location.hash || '';
  if (activeGraph) { activeGraph.destroy(); activeGraph = null; }
  closeResults();
  if (!user && token()) {
    try { user = (await api('GET', '/me')).user; } catch (e) { sessionStorage.removeItem('tip_token'); }
  }
  $('#top').hidden = !user;
  app.className = '';
  if (!user) return app.replaceChildren(authView(hash === '#/register' ? 'register' : 'login'));

  $('#who').textContent = user.username + ' · ' + (ROLES[user.role] || user.role);
  const links = [['#/', 'Панель'], ['#/incidents', 'Инциденты'], ['#/requests', 'Заявки'], ['#/graph', 'Граф']];
  if (isAdmin()) links.push(['#/services', 'Сервисы'], ['#/users', 'Пользователи'], ['#/audit', 'Журнал']);
  const current = hash === '' || hash === '#/' ? '#/' : hash;
  $('#nav').replaceChildren(...links.map(([href, text]) =>
    h('a', { href, class: (href === '#/' ? current === '#/' : current.startsWith(href)) ? 'on' : false }, text)));

  try {
    const inc = hash.match(/^#\/incidents\/(\d+)$/);
    const ind = hash.match(/^#\/indicator\/([a-z]+)\/(.+)$/);
    let view;
    if (inc) view = await incidentView(inc[1]);
    else if (ind) {
      let value = ind[2];
      try { value = decodeURIComponent(value); } catch (e) { /* оставляем как есть */ }
      view = await indicatorView(ind[1], value);
    }
    else if (hash === '#/incidents') view = await incidentsView();
    else if (hash === '#/graph') { view = await graphView(); app.className = 'wide'; }
    else if (hash === '#/requests') view = await requestsView();
    else if (hash === '#/services' && isAdmin()) view = await servicesView();
    else if (hash === '#/users' && isAdmin()) view = await usersView();
    else if (hash === '#/audit' && isAdmin()) view = await auditView();
    else view = await dashboardView();
    app.replaceChildren(view);
  } catch (e) {
    if (user) app.replaceChildren(panel('Ошибка', [h('p', null, e.message), h('a', { href: '#/' }, '← На панель')], null, false));
    else render();
  }
}

$('#logout').addEventListener('click', guard(async () => { try { await api('POST', '/auth/logout'); } finally { signOut(); } }));
window.addEventListener('hashchange', render);
render();
