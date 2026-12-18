const NAME = { safe: "Безопасно", notice: "Внимание", spam: "Спам", caution: "Осторожно", danger: "Опасно" };
const ICON = { safe: "shield-check", notice: "shield-alert", spam: "mail", caution: "shield-alert", danger: "shield-x" };
const CHECK_ICON = { ok: "circle-check", warn: "circle-alert", bad: "circle-x", skip: "circle-minus" };

const $ = (id) => document.getElementById(id);
const LV = ["lv-safe", "lv-notice", "lv-spam", "lv-caution", "lv-danger", "lv-off"];

function setLevel(el, level) {
  el.classList.remove(...LV);
  el.classList.add(NAME[level] ? "lv-" + level : "lv-off");
}

function fillSite(level, title, dom, why, icon) {
  const el = $("site");
  setLevel(el, level);
  el.querySelector(".vicon").innerHTML = pgIcon(icon || ICON[level] || "shield-question", 21);
  el.querySelector(".vlvl").textContent = title;
  el.querySelector(".vdom").textContent = dom || "";
  el.querySelector(".vwhy").textContent = why || "";
  el.querySelector(".vwhy").hidden = !why;
}

function renderChecks(list) {
  const ul = $("checks");
  ul.textContent = "";
  $("checksCard").hidden = !list || !list.length;
  // при опасном или подозрительном сайте подробности раскрыты сразу
  for (const c of list || []) {
    const li = document.createElement("li");
    const i = document.createElement("span");
    i.className = "ci " + c.state;
    i.innerHTML = pgIcon(CHECK_ICON[c.state] || "circle-minus", 17);
    const t = document.createElement("div");
    const b = document.createElement("b");
    b.textContent = c.title;
    const s = document.createElement("span");
    s.textContent = c.text;
    t.append(b, s);
    li.append(i, t);
    ul.append(li);
  }
}

function renderFeeds(f) {
  const src = (f && f.sources) || {};
  const n = (k) => (src[k] && src[k].count ? src[k].count.toLocaleString("ru-RU") : "—");
  $("fOp").textContent = n("openphish");
  $("fPt").textContent = n("phishtank");
  const dates = Object.values(src).map((m) => m.updated).filter(Boolean).sort();
  const errs = Object.entries(src).filter(([, m]) => m.error).map(([k]) => k === "openphish" ? "OpenPhish" : "PhishTank");
  const note = $("feedNote");
  note.classList.toggle("err", errs.length > 0);
  note.textContent = errs.length
    ? `Не скачался ${errs.join(" и ")}, используется прежняя копия`
    : dates.length ? `Списки обновлены ${fmtDate(dates[dates.length - 1])}. Скачиваются только по кнопке «Обновить»`
    : "Списки ещё не загружены: нажмите «Обновить»";
}

function fmtDate(s) {            // «2026-11-12 11:11» -> «12.11 в 11:11»
  const m = /^(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d)/.exec(s || "");
  return m ? `${m[3]}.${m[2]} в ${m[4]}` : s;
}

function render(state, tab) {
  const t = state.tab;
  let host = "";
  try { host = new URL(tab.url).hostname.replace(/^www\./, ""); } catch {}
  if (!/^https?:/.test(tab.url || "")) {
    fillSite(null, "Не проверяется", "", "Служебная страница браузера", "shield");
    renderChecks(null);
  } else if (t && t.result) {
    const r = t.result;
    // версия 1.8: единая оценка риска 0–100 (common/risk.py)
    const rk = typeof r.risk === "number" ? ` · риск ${r.risk} из 100` : "";
    fillSite(r.level, (NAME[r.level] || r.level_text) + rk, r.domain || host, r.why);
    renderChecks((r.checks || []).concat(r.risk_parts && r.risk_parts.length ? [{
      state: r.risk >= 70 ? "bad" : r.risk >= 40 ? "warn" : "ok", title: "Почему такой уровень",
      text: r.verdict_explain || `${r.risk} из 100`,     // версия 1.8: сводка сервиса (common/risk.py)
    }] : []));
    $("checksCard").open = r.level !== "safe";
  } else if (t && t.error) {
    fillSite(null, "Не проверено", host, t.error + ". Запустите run_server.bat в папке программы.", "server-off");
    renderChecks(null);
  } else {
    fillSite(null, "Ещё не проверено", host, "Обновите страницу или нажмите кнопку проверки", "shield-question");
    renderChecks(null);
  }

  // свои отметки: «это ошибка», «это фишинг», «убрать отметку»
  const res = t && t.result;
  const canMark = /^https?:/.test(tab.url || "") && !!state.health;
  $("marks").hidden = !canMark;
  if (canMark) {
    const marked = res && res.user_mark;
    $("markReset").hidden = !marked;
    $("markSafe").hidden = !!marked || !res || res.level === "safe";
    $("markPhish").hidden = !!marked || (res && res.level === "danger");
    const send = (label) => async () => {
      await chrome.runtime.sendMessage({ type: "feedback", url: tab.url, label, tabId: tab.id, recheck: true, open: !!tab.blocked,
                                         level: res ? res.level : "", p: res ? res.p : 0 });
      render(await chrome.runtime.sendMessage({ type: "popup_state", tabId: tab.id }), tab);
    };
    $("markSafe").onclick = send("safe");
    $("markPhish").onclick = send("phish");
    $("markReset").onclick = send("reset");
  }

  if (t && t.email && t.email.result && !t.email.result.error) {
    const r = t.email.result;
    const m = $("mail");
    m.hidden = false;
    setLevel(m, r.level);
    m.querySelector(".lvl").textContent = "Письмо: " + (NAME[r.level] || r.level).toLowerCase() +
      (t.email.subject ? " · " + t.email.subject : "");
    m.querySelector(".why").textContent = r.reasons.join("; ");
  }

  const h = state.health;
  $("srvBox").className = "srv " + (h ? "on" : "off");
  $("srv").textContent = h ? "сервис работает" : "сервис не запущен";
  // версия 1.8.1: надпись о модели писем внизу окна убрана по просьбе Владимира
  renderFeeds(h && h.feeds);
  $("updFeeds").disabled = !h;

  const js = state.today || {};
  $("jChecked").textContent = ((js.sites || 0) + (js.emails || 0) + (js.links || 0)).toLocaleString("ru-RU");
  $("jWarned").textContent = js.warned || 0;
  $("jBlocked").textContent = js.blocked || 0;

  for (const k of ["enabled", "gmail", "block", "hover", "ads", "journal", "nnOnly", "ageCheck"]) {
    const box = $(k);
    box.checked = !!state.settings[k];
    box.onchange = () => chrome.storage.local.set({ [k]: box.checked });
  }
}

async function busy(btn, fn) {
  btn.disabled = true;
  btn.classList.add("busy");
  try { return await fn(); } finally { btn.disabled = false; btn.classList.remove("busy"); }
}

(async () => {
  pgIconsIn();
  $("ver").textContent = chrome.runtime.getManifest().version;
  // popup.html?tab=<id> — открыть окно для конкретной вкладки (для снимков экрана в отчёт)
  const forced = parseInt(new URLSearchParams(location.search).get("tab"), 10);
  let tab = forced ? await chrome.tabs.get(forced)
                   : (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
  // версия 1.12.2: на странице блокировки окно показывает вердикт и проверки заблокированного сайта
  // (раньше там было «Не проверяется: служебная страница», и казалось, что сервис не работает)
  const warnPage = chrome.runtime.getURL("warning.html");
  if ((tab.url || "").startsWith(warnPage)) {
    const u = new URL(tab.url).searchParams.get("u");
    if (u) tab = { ...tab, url: u, blocked: true };
  }
  const state = () => chrome.runtime.sendMessage({ type: "popup_state", tabId: tab.id });
  render(await state(), tab);

  $("openJournal").onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL("journal.html") });
  // версия 1.14: почтовый сторож — сводка за сегодня и переход на страницу «Почта»
  $("openMail").onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL("mail.html") });
  chrome.runtime.sendMessage({ type: "mail_status" }, (m) => {
    if (chrome.runtime.lastError || !m || m.error) { $("mailSum").textContent = m && m.error ? m.error : "сервис не запущен"; return; }
    if (!m.connected) { $("mailSum").textContent = "почтовый сторож не подключён"; return; }
    const t = m.today || {};
    const mode = { off: "выключен", labels: "только метки", move: "метки и перенос" }[m.mode] || m.mode;
    $("mailSum").textContent = `Сегодня: люди ${t.people || 0}, важное ${t.important || 0}, рассылки ${t.newsletters || 0}, ` +
      `фишинг ${t.phishing || 0} · ${mode}`;
  });
  // версия 1.11: отчёт по странице (пункт 18) и проверка ссылки без открытия (пункт 19)
  $("openReport").disabled = !/^https?:/.test(tab.url || "");
  $("openReport").onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL("report.html") + "?tab=" + tab.id });
  $("openAnalyze").onclick = () => chrome.tabs.create({ url: chrome.runtime.getURL("analyze.html") });

  $("recheck").onclick = () => busy($("recheck"), async () => {
    await chrome.runtime.sendMessage({ type: "recheck", tabId: tab.id, url: tab.url });
    render(await state(), tab);
  });

  // версия 1.8: дообучение модели адресов по кнопке, когда накопится достаточно отметок
  const fbRender = (r) => {
    if (!r || (r.error && r.marks === undefined)) {
      $("fbNote").textContent = (r && r.error) || "Сервис не запущен";
      $("fbStart").disabled = true; return;
    }
    $("fbSafe").textContent = r.safe; $("fbPhish").textContent = r.phish;
    const L = r.last;
    let note = r.running ? `Идёт дообучение (начато ${r.started}), это займёт несколько минут…`
      : r.marks < r.min_marks ? `Отметок ${r.marks} из ${r.min_marks} нужных. Отмечайте ошибки кнопками «Это ошибка» и «Это фишинг».`
      : `Отметок достаточно (${r.marks}), можно дообучить модель адресов.`;
    if (L && !r.running) {
      note = (L.applied ? "Стоит модель, дообученная " : "Дообучено ") + `${L.finished} на ${L.marks} отметках: исправлено ${L.fixed}% ` +
        `отмеченных, ловит свежий фишинг ${L.recall_after}% (было ${L.recall_before}%), ложные до ${L.fpr_after}% (было ${L.fpr_before}%). ` +
        (L.applied ? "" : L.passes ? "Проверку на прежних тестах прошла." : "Проверку на прежних тестах НЕ прошла: ставить нельзя, нужна прежняя модель.");
    }
    if (r.error) note = r.error + ". " + note;
    if (r.done) note = r.done[0].toUpperCase() + r.done.slice(1) + ". " + note;
    $("fbNote").textContent = note;
    $("fbStart").disabled = r.running || r.marks < r.min_marks;
    $("fbApply").hidden = !(L && L.passes && !L.applied && !r.running);
    $("fbBack").hidden = !(String(r.model || "").startsWith("url_fb_user"));
    if (r.running) setTimeout(async () => fbRender(await chrome.runtime.sendMessage({ type: "retrain" })), 5000);
  };
  fbRender(await chrome.runtime.sendMessage({ type: "retrain" }));
  for (const [id, action] of [["fbStart", "start"], ["fbApply", "apply"], ["fbBack", "rollback"]]) {
    $(id).onclick = () => busy($(id), async () => fbRender(await chrome.runtime.sendMessage({ type: "retrain", action })));
  }

  $("updFeeds").onclick = () => busy($("updFeeds"), async () => {
    $("feedNote").classList.remove("err");
    $("feedNote").textContent = "Скачиваю OpenPhish и PhishTank…";
    const r = await chrome.runtime.sendMessage({ type: "update_feeds" });
    if (!r || r.error) {
      $("feedNote").classList.add("err");
      $("feedNote").textContent = (r && r.error) || "Не удалось обновить списки";
      return;
    }
    renderFeeds(r);
    if (!Object.values(r.sources || {}).some((m) => m.error)) {
      $("feedNote").textContent = `Готово: ${r.urls.toLocaleString("ru-RU")} адресов за ${(r.ms / 1000).toFixed(1).replace(".", ",")} с`;
    }
  });
})();
