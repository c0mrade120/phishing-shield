// Фоновый скрипт: следит за вкладками, спрашивает локальный сервис и показывает результат.
const API = "http://127.0.0.1:8765";

const BADGE = {
  safe:    { text: "",  color: "#2e7d32" },
  notice:  { text: "!", color: "#f9a825" },
  spam:    { text: "!", color: "#f9a825" },
  caution: { text: "!", color: "#ef6c00" },
  danger:  { text: "✖", color: "#c62828" },
  offline: { text: "?", color: "#757575" },
};

const cache = new Map();          // url|флаги -> результат (в памяти, пока жив фоновый скрипт)
const tabResults = new Map();     // tabId -> {url, result}
const leaving = new Map();        // tabId -> опасный адрес, с которого пользователь уходит кнопкой «Уйти»
const tabOauth = new Map();       // tabId -> права, которые просило приложение на странице согласия (пункт 11)

async function api(path, data, opts = {}) {
  // режим «только нейросеть» (версия 1.7): сервис не смотрит списки, белый список и правила.
  // К проверке скачиваний не применяется (opts.nn === false): без белого списка нейросеть по голому адресу
  // считает фишинговыми даже roblox.com, и обычные скачивания с популярных сайтов получали «ОПАСНО».
  const st = await chrome.storage.local.get({ nnOnly: false, ageCheck: true });
  if (data && opts.nn !== false && st.nnOnly) data = { ...data, mode: "nn" };
  // версия 1.14: переключатель «Возраст домена» — без него сервис не делает запросов RDAP/WHOIS
  if (data && !st.ageCheck && !path.startsWith("/mail/")) data = { ...data, age: false };
  const opt = data
    ? { method: "POST", headers: { "Content-Type": "application/json", "X-Phish-Guard": "1" }, body: JSON.stringify(data) }
    : {};
  const r = await fetch(API + path, opt);
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

async function settings() {
  const s = await chrome.storage.local.get({ enabled: true, gmail: true, block: true, hover: true, journal: true, nnOnly: false, downloads: true, ads: true, ageCheck: true });
  return s;
}

// ------------------------------------------------------------------ журнал
// Хранится только в браузере (chrome.storage.local): последние 1000 срабатываний и счётчики по дням.
const JOURNAL_MAX = 1000;
let journalQueue = Promise.resolve();
const recentKeys = new Map();   // «вид|адрес|уровень» -> время, чтобы не писать одно и то же подряд

function day(ts = Date.now()) {
  const d = new Date(ts);
  return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
}

function journal(entry, counter) {
  journalQueue = journalQueue.then(async () => {
    const s = await chrome.storage.local.get({ journal: true, journalLog: [], journalStats: {} });
    if (!s.journal) return;
    const stats = s.journalStats;
    const today = stats[day()] || (stats[day()] = { sites: 0, emails: 0, links: 0, warned: 0, blocked: 0 });
    if (counter) today[counter] = (today[counter] || 0) + 1;
    let log = s.journalLog;
    if (entry) {
      const key = entry.kind + "|" + (entry.url || entry.subject || "") + "|" + entry.level + "|" + (entry.action || "");
      const now = Date.now();
      if (!recentKeys.has(key) || now - recentKeys.get(key) > 10 * 60 * 1000) {
        recentKeys.set(key, now);
        if (recentKeys.size > 500) recentKeys.clear();
        if (entry.action === "blocked") today.blocked++; else if (!entry.action) today.warned++;
        log.unshift({ t: now, ...entry });
        if (log.length > JOURNAL_MAX) log = log.slice(0, JOURNAL_MAX);
      }
    }
    const days = Object.keys(stats).sort();
    for (const d of days.slice(0, Math.max(0, days.length - 90))) delete stats[d];   // счётчики за 90 дней
    await chrome.storage.local.set({ journalLog: log, journalStats: stats });
  }).catch(() => {});
}

function journalSite(url, r, action) {
  if (!action && (!r || r.level === "safe")) return;
  journal({ kind: "site", level: r ? r.level : "danger", domain: (r && r.domain) || hostOf(url),
            url: url.slice(0, 300), why: r ? r.why : "", source: (r && r.source) || "model", action });
}

function isCheckable(url) {
  return /^https?:\/\//i.test(url || "");
}

function hostOf(url) {
  try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return ""; }
}

async function isAllowed(url) {
  const { allowed = [] } = await chrome.storage.session.get("allowed");
  return allowed.includes(hostOf(url));
}

async function checkUrl(url, page = {}) {
  const { nnOnly } = await chrome.storage.local.get({ nnOnly: false });
  const key = (nnOnly ? "nn|" : "") + url + "|" + JSON.stringify(page);
  if (cache.has(key)) return cache.get(key);
  const r = await api("/check_url", { url, page });
  if (cache.size > 1000) cache.clear();
  if (!r.age_pending) cache.set(key, r);   // возраст домена ещё запрашивается: спросим снова
  return r;
}

// ------------------------------------------------------------------ пункт 10: отпечатки паролей
// Отпечаток = первые 12 байт PBKDF2-SHA-256 (150 000 повторов) от пароля с солью, которая создаётся один раз
// в этом браузере. По отпечатку пароль не восстановить; переборщику мешают соль и число повторов.
// Хранится: {salt, prints: {отпечаток: [сайты, где пароль вводили]}} — до 300 отпечатков, до 20 сайтов у каждого.
function regdomOf(url) {
  const h = hostOf(url);
  const p = h.split(".");
  return p.length > 2 && /^(com|co|org|net|gov|edu|msk|spb)$/.test(p[p.length - 2]) ? p.slice(-3).join(".") : p.slice(-2).join(".");
}

async function pwPrint(pw, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 150000 }, key, 96);
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

let pwQueue = Promise.resolve();
function pwCheck(pw, url, record) {
  const job = pwQueue.then(async () => {
    if (pw.length < 6 || !isCheckable(url)) return { others: [] };
    const st = await chrome.storage.local.get({ pwPrints: null });
    let db = st.pwPrints;
    if (!db || !db.salt) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      db = { salt: btoa(String.fromCharCode(...salt)), prints: {} };
    }
    const salt = Uint8Array.from(atob(db.salt), (c) => c.charCodeAt(0));
    const fp = await pwPrint(pw, salt);
    const site = regdomOf(url);
    const sites = db.prints[fp] || [];
    const others = sites.filter((d) => d !== site);
    // запоминаем сайт только когда пароль отправляют на проверенный безопасный сайт (record):
    // поддельный сайт не должен попасть в список «где вы вводили этот пароль»
    if (record && !sites.includes(site)) {
      db.prints[fp] = [site, ...sites].slice(0, 20);
      const keys = Object.keys(db.prints);
      if (keys.length > 300) delete db.prints[keys[0]];
      await chrome.storage.local.set({ pwPrints: db });
    } else if (!st.pwPrints) {
      await chrome.storage.local.set({ pwPrints: db });
    }
    return { others: others.slice(0, 5), known: sites.includes(site) };
  });
  pwQueue = job.catch(() => {});
  return job;
}

function setBadge(tabId, level, title) {
  const b = BADGE[level] || BADGE.offline;
  chrome.action.setBadgeText({ tabId, text: b.text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: b.color }).catch(() => {});
  chrome.action.setTitle({ tabId, title: "Фишинг-щит: " + title }).catch(() => {});
}

async function handleNavigation(tabId, url) {
  const s = await settings();
  if (!s.enabled || !isCheckable(url)) return;
  let r;
  try {
    r = await checkUrl(url);
  } catch (e) {
    tabResults.set(tabId, { url, result: null, error: "Сервис не запущен" });
    setBadge(tabId, "offline", "локальный сервис не запущен");
    return;
  }
  tabResults.set(tabId, { url, result: r });
  if (r.oauth) tabOauth.set(tabId, { oauth: r.oauth, host: hostOf(url), t: Date.now() });
  setBadge(tabId, r.level, r.level_text + " — " + r.why);
  journal(null, "sites");
  if (r.level !== "danger" || !s.block) journalSite(url, r);   // блокировку запишет maybeBlock
  if (leaving.get(tabId) !== url) leaving.delete(tabId);
  await maybeBlock(tabId, url, r, s);
}

// «ОПАСНО» -> страница-предупреждение (по адресу, по спискам или по содержимому страницы)
// Ссылка на файл программы или архив (…/setup.exe): нейросеть по адресу почти всегда считает такой путь
// фишинговым, поэтому вкладку не блокируем — решение о скачивании принимает проверка скачиваний (пункт 20).
const FILE_RE = /\.(exe|msi|msix|scr|bat|cmd|com|js|vbs|ps1|hta|lnk|apk|jar|iso|img|zip|rar|7z|gz|dmg|pkg)$/i;
function isFileUrl(url) { try { return FILE_RE.test(new URL(url).pathname); } catch { return false; } }

async function maybeBlock(tabId, url, r, s) {
  if (r.level !== "danger" || !s.block || (await isAllowed(url))) return;
  if (r.source !== "list" && isFileUrl(url)) return;
  if (leaving.get(tabId) === url) {
    // пользователь нажал «Уйти», а шаг назад снова ведёт на опасный сайт: шагаем ещё дальше
    chrome.tabs.goBack(tabId).catch(() => chrome.tabs.remove(tabId));
    return;
  }
  const w = chrome.runtime.getURL("warning.html") +
    "?u=" + encodeURIComponent(url) + "&why=" + encodeURIComponent(r.why) + "&p=" + r.p +
    "&src=" + encodeURIComponent(r.source || "model") +
    (typeof r.risk === "number" ? "&risk=" + r.risk : "") +
    // версия 1.12.2: все проверки и «почему такой уровень» — чтобы на странице блокировки была видна причина
    (r.checks && r.checks.length ? "&ch=" + encodeURIComponent(JSON.stringify(
      r.checks.map((c) => ({ s: c.state, t: c.title, x: String(c.text || "").slice(0, 400) })))) : "") +
    (r.verdict_explain ? "&ve=" + encodeURIComponent(r.verdict_explain) : "") +
    (r.mode === "nn" ? "&nn=1" : "") +
    (r.explain ? "&ex=" + encodeURIComponent(JSON.stringify({
      s: r.explain.summary,
      parts: r.explain.parts.map((x) => ({ t: x.text, k: x.kind_text, e: x.effect, pw: x.p_without, h: x.hints })),
    })) : "");
  // onBeforeNavigate и onUpdated могут сообщить об одном адресе: второй раз не перенаправляем
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (tab && (tab.pendingUrl || tab.url) === w) return;
  journalSite(url, r, "blocked");
  chrome.tabs.update(tabId, { url: w });
}

// ------------------------------------------------------------------ пункт 13: подмена фоновой вкладки
// Ссылка с target=_blank даёт новой странице доступ к прежней вкладке (window.opener): пока вы читаете новую,
// мошенническая страница незаметно открывает в прежней вкладке поддельный вход. Отмечаем вкладку, которая
// сменила сайт, находясь в фоне и не по вашему вводу адреса; на такой странице с паролем будет предупреждение.
const tabLastUrl = new Map();      // tabId -> последний адрес основной страницы
const tabSwapped = new Map();      // tabId -> {from, to, t}
let userTab = null;                 // вкладка, которую вы видите сейчас (последняя активированная)
chrome.tabs.onActivated.addListener((i) => { userTab = i.tabId; });
chrome.windows.onFocusChanged.addListener(async (w) => {
  if (w === chrome.windows.WINDOW_ID_NONE) return;
  const [t] = await chrome.tabs.query({ active: true, windowId: w }).catch(() => []);
  if (t) userTab = t.id;
});
chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([t]) => { if (t && userTab === null) userTab = t.id; }).catch(() => {});
chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (d.frameId !== 0 || !isCheckable(d.url)) return;
  const last = tabLastUrl.get(d.tabId);
  tabLastUrl.set(d.tabId, { url: d.url, t: Date.now() });
  const prev = last && last.url;
  if (!prev || regdomOf(prev) === regdomOf(d.url)) return;
  // пересылки при открытии ссылки (сокращатели, обёртки) — не подмена: прежняя страница должна простоять хотя бы 5 секунд
  if (Date.now() - last.t < 5000) return;
  const q = d.transitionQualifiers || [];
  if (q.includes("from_address_bar") || q.includes("forward_back") || q.includes("server_redirect") ||
      ["typed", "auto_bookmark", "reload", "generated", "keyword"].includes(d.transitionType)) return;
  if (d.tabId === userTab) return;          // вкладка, на которой вы сейчас: адрес сменили вы сами
  tabSwapped.set(d.tabId, { from: regdomOf(prev), to: regdomOf(d.url), t: Date.now() });
});
chrome.tabs.onRemoved.addListener((tabId) => { tabLastUrl.delete(tabId); tabSwapped.delete(tabId); });

// ------------------------------------------------------------------ пункт 14: цепочка перенаправлений вкладки
// Браузер сообщает начальный адрес (onBeforeNavigate) и итоговый (onCommitted с пометкой server_redirect);
// переходы, которые делает сама страница (meta refresh, location=), приходят с пометкой client_redirect.
const navStart = new Map();        // tabId -> адрес, с которого началась навигация
const tabChain = new Map();        // tabId -> {urls: [...], t}
chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  if (d.frameId !== 0) return;
  const now = Date.now();
  const list = (navStart.get(d.tabId) || []).filter((x) => now - x.t < 60000);
  list.push({ url: d.url, t: now });
  navStart.set(d.tabId, list.slice(-6));
});
chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId !== 0) return;
  // любая открывшаяся страница (в том числе страница блокировки) завершает прежнюю навигацию:
  // иначе заблокированный адрес попал бы в цепочку следующего сайта
  if (!isCheckable(d.url)) { navStart.delete(d.tabId); tabChain.delete(d.tabId); return; }
  const q = d.transitionQualifiers || [];
  const prev = tabChain.get(d.tabId);
  let urls = q.includes("client_redirect") && prev && Date.now() - prev.t < 15000 ? prev.urls.slice() : [];
  // навигация началась с одного адреса, а открылся другой: значит, его переадресовал сервер
  const now = Date.now();
  for (const x of navStart.get(d.tabId) || []) {
    if (now - x.t < 60000 && x.url !== d.url && isCheckable(x.url) && urls[urls.length - 1] !== x.url) urls.push(x.url);
  }
  navStart.delete(d.tabId);
  urls.push(d.url);
  tabChain.set(d.tabId, { urls: urls.slice(-12), t: Date.now() });
});
chrome.tabs.onRemoved.addListener((tabId) => { navStart.delete(tabId); tabChain.delete(tabId); });
// навигация, которая не открыла страницу (скачивание файла, отмена, ошибка), — не часть цепочки следующего сайта
chrome.webNavigation.onErrorOccurred.addListener((d) => { if (d.frameId === 0) navStart.delete(d.tabId); });
function forgetNavUrl(url) {
  for (const [tabId, list] of navStart) navStart.set(tabId, list.filter((x) => x.url !== url));
}

// ------------------------------------------------------------------ пункт 20: скачивания
// Сам файл не проверяется: смотрим, откуда он (адрес файла и страница, где нажали) и что это за тип.
// При подозрении скачивание ставится на паузу и открывается страница с причиной и кнопками.
const dlChecked = new Set();
const dlWarned = new Set();
async function onDownload(item) {
  const s = await settings();
  if (!s.enabled || s.downloads === false || dlChecked.has(item.id)) return;
  // только скачивания, которые идут сейчас: при запуске браузера и перезагрузке расширения Edge сообщает и о
  // старых записях из истории загрузок — их проверять незачем (версия 1.12.2)
  if (item.state !== "in_progress" || (item.startTime && Date.now() - Date.parse(item.startTime) > 120000)) return;
  dlChecked.add(item.id);
  const url = item.finalUrl || item.url || "";
  if (!isCheckable(url) && !isCheckable(item.referrer || "")) return;
  let refLevel = "";
  for (const [, v] of tabResults) if (item.referrer && v.url === item.referrer && v.result) refLevel = v.result.level;
  let r;
  try {
    r = await api("/check_download", { url, referrer: item.referrer || "", filename: item.filename || "", mime: item.mime || "", ref_level: refLevel }, { nn: false });
  } catch (e) { return; }
  if (r.level === "safe" || dlWarned.has(item.id)) return;
  dlWarned.add(item.id);
  try { await chrome.downloads.pause(item.id); } catch (e) {}
  journal({ kind: "site", level: r.level, domain: r.domain || hostOf(url), url: url.slice(0, 300),
            why: "скачивание: " + (r.reasons || []).join("; ").slice(0, 300), source: "download", action: "paused" });
  const w = chrome.runtime.getURL("download.html") + "?id=" + item.id + "&d=" + encodeURIComponent(JSON.stringify({
    level: r.level, reasons: r.reasons, kind: r.kind_text, name: (r.kind && r.kind.name) || (item.filename || "").split(/[\\/]/).pop(),
    src: r.source, ref: r.referrer, url: url.slice(0, 300) }));
  chrome.tabs.create({ url: w });
}
if (chrome.downloads) {
  chrome.downloads.onCreated.addListener((item) => { forgetNavUrl(item.url); forgetNavUrl(item.finalUrl); onDownload(item); });
  // имя файла часто становится известно чуть позже: тогда проверяем ещё раз
  chrome.downloads.onChanged.addListener((d) => {
    if (d.filename && d.filename.current && !dlChecked.has("n" + d.id)) {
      dlChecked.add("n" + d.id);
      chrome.downloads.search({ id: d.id }).then(([it]) => { if (it && it.state === "in_progress") { dlChecked.delete(it.id); onDownload(it); } }).catch(() => {});
    }
  });
}

// ------------------------------------------------------------------ пункт 17: блокировка рекламы своей нейросетью
// Сайт-источник попадает в правила блокировки браузера, только если нейросеть видела с него не меньше двух
// рекламных адресов и ни одного обычного, и только для сторонних запросов (сам сайт так не ломается).
let adQueue = Promise.resolve();
function adLearn(page, items) {
  adQueue = adQueue.then(async () => {
    const me = regdomOf(page || "");
    const st = await chrome.storage.local.get({ adHosts: {}, adRules: {} });
    const hosts = st.adHosts, rules = st.adRules;
    const add = [];
    for (const x of items) {
      let h = "";
      try { h = new URL(x.u).hostname.toLowerCase(); } catch { continue; }
      if (!h || regdomOf("https://" + h) === me) continue;
      const v = hosts[h] || (hosts[h] = { ad: 0, ok: 0, pmax: 0 });
      if (x.ad) { v.ad++; v.pmax = Math.max(v.pmax, x.p); } else v.ok++;
      if (v.ad >= 2 && v.ok === 0 && v.pmax >= 0.9 && !rules[h] && Object.keys(rules).length < 3000) add.push(h);
    }
    const keys = Object.keys(hosts);
    if (keys.length > 5000) for (const k of keys.slice(0, keys.length - 5000)) delete hosts[k];
    if (add.length && chrome.declarativeNetRequest) {
      let id = Math.max(0, ...Object.values(rules)) + 1;
      const newRules = add.map((h) => ({ id: (rules[h] = id++), priority: 1, action: { type: "block" },
        condition: { requestDomains: [h], domainType: "thirdParty",
                     resourceTypes: ["script", "sub_frame", "image", "xmlhttprequest", "ping", "media"] } }));
      try { await chrome.declarativeNetRequest.updateDynamicRules({ addRules: newRules }); } catch (e) { for (const h of add) delete rules[h]; }
    }
    await chrome.storage.local.set({ adHosts: hosts, adRules: rules });
  }).catch(() => {});
}
function adCount(n) {
  journalQueue = journalQueue.then(async () => {
    const s = await chrome.storage.local.get({ journalStats: {} });
    const today = s.journalStats[day()] || (s.journalStats[day()] = { sites: 0, emails: 0, links: 0, warned: 0, blocked: 0 });
    today.ads = (today.ads || 0) + n;
    await chrome.storage.local.set({ journalStats: s.journalStats });
  }).catch(() => {});
}
// выключили «Убирать рекламу» — снимаем все правила блокировки
chrome.storage.onChanged.addListener(async (c) => {
  if (c.ads && c.ads.newValue === false && chrome.declarativeNetRequest) {
    const old = await chrome.declarativeNetRequest.getDynamicRules();
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: old.map((r) => r.id) });
    await chrome.storage.local.set({ adRules: {}, adHosts: {} });
  }
});

// ------------------------------------------------------------------ пункт 19: «Проверить ссылку» в меню правой кнопки
chrome.runtime.onInstalled.addListener(() => {
  if (!chrome.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "pg-analyze", title: "Проверить ссылку, не открывая (Фишинг-щит)", contexts: ["link"] });
  });
});
if (chrome.contextMenus) {
  chrome.contextMenus.onClicked.addListener((info) => {
    if (info.menuItemId === "pg-analyze" && info.linkUrl)
      chrome.tabs.create({ url: chrome.runtime.getURL("analyze.html") + "?u=" + encodeURIComponent(info.linkUrl) });
  });
}

// Проверка ещё до загрузки страницы: опасный сайт не успевает открыться.
chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  if (d.frameId === 0) handleNavigation(d.tabId, d.url);
});

// Смена адреса без перезагрузки (одностраничные сайты) и запасной вариант.
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.url) handleNavigation(tabId, info.url);
});

chrome.tabs.onRemoved.addListener((tabId) => { tabResults.delete(tabId); leaving.delete(tabId); tabOauth.delete(tabId); });

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  (async () => {
    const s = await settings();
    const tabId = sender.tab && sender.tab.id;
    if (msg.type === "check_page") {
      // контент-скрипт сообщает, есть ли на странице поля пароля/карты
      if (!s.enabled || !isCheckable(msg.url)) return reply(null);
      try {
        const sw = tabId != null ? tabSwapped.get(tabId) : null;
        if (sw && Date.now() - sw.t < 30 * 60000 && sw.to === regdomOf(msg.url)) msg.page = { ...msg.page, tabnab_from: sw.from };
        // пункт 14: через какие адреса вкладка пришла на эту страницу
        const ch = tabId != null ? tabChain.get(tabId) : null;
        if (ch && ch.urls.length > 1 && regdomOf(ch.urls[ch.urls.length - 1]) === regdomOf(msg.url))
          msg.page = { ...msg.page, redirects: ch.urls.slice(0, -1) };
        let r = await checkUrl(msg.url, msg.page);
        // пункт 11: страница согласия часто открывается после пересылок (вход, выбор аккаунта), и права
        // видны только в первом адресе. Запоминаем их для вкладки на 10 минут в пределах того же поставщика.
        if (tabId != null) {
          const o = tabOauth.get(tabId);
          if (r.oauth) tabOauth.set(tabId, { oauth: r.oauth, host: hostOf(msg.url), t: Date.now() });
          else if (o && Date.now() - o.t < 600000 && regdomOf(msg.url) === regdomOf("https://" + o.host)) r = { ...r, oauth: o.oauth };
        }
        if (tabId != null) {
          tabResults.set(tabId, { url: msg.url, result: r });
          setBadge(tabId, r.level, r.level_text + " — " + r.why);
          if (r.level !== "danger" || !s.block) journalSite(msg.url, r);
          maybeBlock(tabId, msg.url, r, s);
        }
        reply(r);
      } catch (e) {
        reply(null);
      }
    } else if (msg.type === "pw_check") {
      // пункт 10: повтор пароля на другом сайте. Хранятся только отпечатки (PBKDF2 с солью этого браузера),
      // сам пароль не сохраняется и не уходит даже в локальный сервис.
      if (!s.enabled) return reply(null);
      // безопасность сайта берём в момент прихода сообщения: после отправки формы вкладка уходит на новый адрес,
      // и проверка одного адреса без содержимого страницы могла бы показаться «безопасной»
      const t = tabId != null ? tabResults.get(tabId) : null;
      const safeHere = msg.level === "safe" && !!t && !!t.result && t.result.level === "safe" && regdomOf(t.url || "") === regdomOf(msg.url || "");
      try { reply(await pwCheck(msg.pw || "", msg.url || "", !!msg.record && safeHere)); } catch (e) { reply(null); }
    } else if (msg.type === "check_ads") {
      // пункт 17: нейросеть рекламы
      if (!s.enabled || !s.ads) return reply(null);
      try {
        const r = await api("/check_ads", { page: msg.page, items: msg.items || [] });
        adLearn(msg.page, r.items || []);
        reply(r);
      } catch (e) { reply(null); }
    } else if (msg.type === "ads_hidden") {
      adCount(msg.n || 0);
      reply(true);
    } else if (msg.type === "analyze_link") {
      // пункт 19: анализатор ссылки без открытия
      try { reply(await api("/analyze_link", { href: msg.href || "" })); } catch (e) { reply({ error: "Сервис не запущен" }); }
    } else if (msg.type === "check_links") {
      try { reply(await api("/check_links", { urls: msg.urls || [] })); } catch (e) { reply({ error: "Сервис не запущен" }); }
    } else if (msg.type === "report_state") {
      // пункт 18: всё, что известно о вкладке, для отчёта по странице
      const t = tabResults.get(msg.tabId) || null;
      const tab = await chrome.tabs.get(msg.tabId).catch(() => null);
      let links = null;
      try { links = await chrome.tabs.sendMessage(msg.tabId, { type: "page_links" }); } catch (e) {}
      const { journalLog = [] } = await chrome.storage.local.get("journalLog");
      const site = tab ? regdomOf(tab.url || "") : "";
      reply({ tab: t, url: tab && tab.url, title: tab && tab.title, chain: (tabChain.get(msg.tabId) || {}).urls || [],
              links, downloads: journalLog.filter((e) => e.source === "download" && regdomOf(e.url || "") === site).slice(0, 10) });
    } else if (msg.type === "download_action") {
      // кнопки на странице предупреждения о скачивании
      const id = Number(msg.id);
      try {
        const [it] = await chrome.downloads.search({ id });
        if (msg.action === "resume") { if (it && it.state === "in_progress") await chrome.downloads.resume(id); }
        else if (it && it.state === "complete") {        // файл успел скачаться: удаляем его с диска
          await chrome.downloads.removeFile(id).catch(() => {});
          await chrome.downloads.erase({ id }).catch(() => {});
        } else { await chrome.downloads.cancel(id).catch(() => {}); await chrome.downloads.erase({ id }).catch(() => {}); }
        reply({ ok: true });
      } catch (e) { reply({ error: String(e && e.message || e) }); }
    } else if (msg.type === "pw_forget") {
      await chrome.storage.local.remove("pwPrints");
      reply(true);
    } else if (msg.type === "check_email") {
      if (!s.enabled || !s.gmail) return reply(null);
      try {
        const r = await api("/check_email", msg.email);
        journal(r.level === "safe" ? null : {
          kind: "email", level: r.level, subject: (msg.email.subject || "(без темы)").slice(0, 200),
          domain: msg.email.service === "mailru" ? "Mail.ru" : "Gmail",
          why: (r.reasons || []).join("; ").slice(0, 400), source: msg.email.sender || "",
        }, "emails");
        if (tabId != null) {
          const prev = tabResults.get(tabId) || {};
          tabResults.set(tabId, { ...prev, email: { subject: msg.email.subject, result: r } });
        }
        reply(r);
      } catch (e) {
        reply({ error: "Сервис не запущен" });
      }
    } else if (msg.type === "check_link") {
      // подсказка при наведении на ссылку (hover.js)
      if (!s.enabled || !s.hover || !isCheckable(msg.href)) return reply(null);
      const key = "link|" + msg.href + "|" + (msg.text || "");
      if (cache.has(key)) return reply(cache.get(key));
      try {
        const r = await api("/check_link", { href: msg.href, text: msg.text || "" });
        cache.set(key, r);
        journal(r.level === "caution" || r.level === "danger" ? {
          kind: "link", level: r.level, domain: r.domain, url: (r.final || msg.href).slice(0, 300), why: r.why,
          source: "наведение на " + hostOf(sender.tab ? sender.tab.url : ""),
        } : null, "links");
        reply(r);
      } catch (e) {
        reply({ error: "Сервис не запущен" });
      }
    } else if (msg.type === "mail_status") {
      // версия 1.14: сводка почтового сторожа для окна расширения
      try { reply(await api("/mail/status", {}, { nn: false })); } catch (e) { reply({ error: "сервис не запущен" }); }
    } else if (msg.type === "popup_state") {
      let health = null;
      try { health = await api("/health"); } catch {}
      const { journalStats = {} } = await chrome.storage.local.get("journalStats");
      reply({ health, tab: tabResults.get(msg.tabId) || null, settings: s, today: journalStats[day()] || {} });
    } else if (msg.type === "allow_and_go") {
      const { allowed = [] } = await chrome.storage.session.get("allowed");
      allowed.push(hostOf(msg.url));
      await chrome.storage.session.set({ allowed });
      journalSite(msg.url, null, "allowed");
      if (tabId != null) chrome.tabs.update(tabId, { url: msg.url });
      reply(true);
    } else if (msg.type === "leave") {
      // кнопка «Уйти отсюда»: шаг назад, а если истории нет, закрыть вкладку
      if (tabId != null) {
        leaving.set(tabId, msg.url);
        chrome.tabs.goBack(tabId).catch(() => chrome.tabs.remove(tabId));
      }
      reply(true);
    } else if (msg.type === "feedback") {
      // кнопки «Это ошибка» / «Это фишинг» / «Убрать отметку»: сервис запоминает сайт и пишет пример для дообучения
      try {
        const r = await api("/feedback", { url: msg.url, label: msg.label, level: msg.level || "", p: msg.p || 0 });
        cache.clear();
        journal({ kind: "site", level: msg.label === "phish" ? "danger" : "safe", domain: r.host, url: msg.url.slice(0, 300),
                  why: msg.label === "safe" ? "вы отметили: это ошибка, сайту можно доверять"
                     : msg.label === "phish" ? "вы отметили: это фишинг" : "вы убрали свою отметку",
                  source: "user", action: "marked" });
        const tid = msg.tabId != null ? msg.tabId : tabId;
        if (msg.label !== "phish" && msg.open && tid != null) chrome.tabs.update(tid, { url: msg.url });
        else if (tid != null && msg.recheck) await handleNavigation(tid, msg.url);
        reply(r);
      } catch (e) {
        reply({ error: "Сервис не запущен" });
      }
    } else if (msg.type === "retrain") {
      // версия 1.8: дообучение модели адресов на отметках (status / start / apply / rollback)
      try {
        const r = await api("/retrain", { action: msg.action || "status" });
        if (r.done) cache.clear();
        reply(r);
      } catch (e) {
        reply({ error: "Сервис не запущен" });
      }
    } else if (msg.type === "update_feeds") {
      // кнопка «Обновить списки» в окне расширения
      try {
        const r = await api("/update_feeds", {});
        cache.clear();
        reply(r);
      } catch (e) {
        reply({ error: "Сервис не запущен" });
      }
    } else if (msg.type === "recheck") {
      cache.clear();
      if (msg.tabId != null && msg.url) await handleNavigation(msg.tabId, msg.url);
      reply(tabResults.get(msg.tabId) || null);
    } else {
      reply(null);
    }
  })();
  return true; // ответ придёт асинхронно
});
