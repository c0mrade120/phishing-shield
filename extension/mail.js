// Страница «Почта» (версия 1.14): подключение Gmail, режим, очистка, сводка, последние решения, правила.
// Говорит только с локальным сервисом 127.0.0.1:8765. Пароль приложения уходит в сервис один раз
// (/mail/connect) и сохраняется в диспетчере учётных данных Windows; страница его не хранит.
const API = "http://127.0.0.1:8765";
const $ = (id) => document.getElementById(id);
const FOLDER = { people: "Люди", important: "Важное", newsletters: "Рассылки", phishing: "Фишинг", keep: "не трогать" };
const ACTION = { label: "метка", "label+move": "метка, убрано из «Входящих»", move: "перенесено", none: "—",
                 correction: "ваша правка", cleanup: "очистка" };
const SOURCE = { user: "вы добавили", correction: "вы перенесли письмо" };

async function api(path, data = {}) {
  const r = await fetch(API + "/mail/" + path, {
    method: "POST", headers: { "Content-Type": "application/json", "X-Phish-Guard": "1" }, body: JSON.stringify(data),
  });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return r.json();
}

const fmt = (s) => { const d = new Date(s.replace(" ", "T")); return isNaN(d) ? s : d.toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }); };

function msg(text, kind) { const m = $("connMsg"); m.textContent = text || ""; m.className = "msg " + (kind || ""); }

function renderStatus(st) {
  // 1.18: плитки — сколько писем на метках в ящике сейчас (не журнал за день)
  const t = st.counts || st.today || {};
  $("tPeople").textContent = t.people || 0;
  $("tImportant").textContent = t.important || 0;
  $("tNewsletters").textContent = t.newsletters || 0;
  $("tPhishing").textContent = t.phishing || 0;
  $("tUnsure").textContent = t.unsure || 0;
  const on = st.connected;
  $("connDot").className = "dot " + (st.last_error ? "err" : on ? "on" : "");
  const model = { ready: "нейросеть готова", loading: "нейросеть загружается", missing: "нейросети нет, работают правила",
                  error: "нейросеть не загрузилась, работают правила", off: "нейросеть загрузится при первом письме" }[st.model] || "";
  $("connText").textContent = on
    ? `Подключено: ${st.address}. ${st.running ? "Идёт проверка…" : st.last_run ? "Последняя проверка " + fmt(st.last_run) + "." : ""} ${model}`
    : "Почта не подключена";
  // 1.16.1: вход через Google OAuth
  const how = st.auth === "oauth" ? " (вход через Google)" : on ? " (пароль приложения)" : "";
  if (on) $("connText").textContent = $("connText").textContent.replace(`Подключено: ${st.address}.`, `Подключено: ${st.address}${how}.`);
  if (st.needs_relogin) msg("Вход в Google истёк или отозван — нажмите «Войти через Google» снова.", "err");
  else if (st.oauth_state === "waiting") msg("Ждём подтверждения в окне Google…");
  else if (st.oauth_state === "error" && st.oauth_error) msg("Вход через Google не удался: " + st.oauth_error, "err");
  else if (st.last_error) msg("Ошибка: " + st.last_error, "err");
  $("oauthBtn").disabled = !st.oauth_available || st.oauth_state === "waiting";
  $("oauthNote").innerHTML = st.oauth_available
    ? "Откроется окно Google: выберите аккаунт и нажмите «Разрешить». Пароль не нужен, доступ хранится в диспетчере учётных данных Windows и отзывается кнопкой «Отключить»."
    : "Чтобы войти через Google, положите файл клиента (Google Cloud Console → «Компьютерное приложение») в <b>E:\\phishing-detector\\private\\google_client.json</b> — пошагово в TESTING.md, раздел «Вход через Google».";
  $("oauthBox").hidden = on && !st.needs_relogin;
  $("pwBox").hidden = on;
  if (st.oauth_state === "waiting") setTimeout(load, 2000);
  // 1.17: разбор всей почты
  $("bfBox").hidden = !on;
  $("revPanel").hidden = !on;
  $("fbPanel").hidden = !on;
  $("bfBtn").disabled = !!st.running;
  if (st.progress) $("bfNote").textContent = st.running ? `идёт разбор: ${st.progress} писем…` : st.progress;
  if (st.running) setTimeout(load, 3000);
  $("connForm").hidden = on;
  $("connDone").hidden = !on;
  for (const r of document.querySelectorAll("input[name=mode]")) r.checked = r.value === st.mode;
  $("cleanup").checked = !!st.cleanup;
  $("cleanNote").textContent = `раз в сутки в Корзину: «Рассылки» старше ${st.cleanup_days || 30} дней, только непрочитанные и без звёздочки`;
}

function renderRecent(items) {
  const rows = $("rows");
  rows.textContent = "";
  $("empty").hidden = items.length > 0;
  for (const e of items.slice(0, 100)) {
    const tr = document.createElement("tr");
    const td = (cls, text) => { const c = document.createElement("td"); c.className = cls; c.textContent = text; tr.append(c); return c; };
    td("time", fmt(e.time || ""));
    td("from", e.from || "—");
    const f = td("", "");
    const s = document.createElement("span");
    s.className = "fold f-" + (e.folder || "none");
    s.append(document.createElement("i"), FOLDER[e.folder] || "без метки");
    f.append(s);
    td("", e.reason || "");
    td("time", ACTION[e.action] || e.action || "");
    rows.append(tr);
  }
}

function renderRules(rules) {
  const tb = $("rules");
  tb.textContent = "";
  $("rEmpty").hidden = rules.length > 0;
  for (const r of rules.slice().reverse()) {
    const tr = document.createElement("tr");
    const td = (text) => { const c = document.createElement("td"); c.textContent = text; tr.append(c); return c; };
    td(r.match);
    td(FOLDER[r.folder] || r.folder);
    td(SOURCE[r.source] || r.source || "");
    td(r.time || "");
    const c = td("");
    const b = document.createElement("button");
    b.className = "btn quiet";
    b.innerHTML = pgIcon("x", 14);
    b.title = "Удалить правило";
    b.onclick = async () => renderRules((await api("rules", { action: "del", match: r.match })).rules || []);
    c.append(b);
    tb.append(tr);
  }
}

// ---------------------------------------------------------------- 1.18: «Требуют решения» и дообучение
const FOLD = ["people", "important", "newsletters", "phishing"];
let revItems = [];

function revMsg(text, kind) { const m = $("revMsg"); m.textContent = text || ""; m.className = "msg " + (kind || ""); }

function renderReview(r) {
  revItems = (r && r.items) || [];
  const pl = (n) => n % 10 === 1 && n % 100 !== 11 ? "письмо" : [2, 3, 4].includes(n % 10) && ![12, 13, 14].includes(n % 100) ? "письма" : "писем";
  $("revCount").textContent = r && r.ok ? `${r.total} ${pl(r.total)}` + (r.total > revItems.length ? `, показаны последние ${revItems.length}` : "") : "";
  const tb = $("revRows");
  tb.textContent = "";
  $("revEmpty").hidden = revItems.length > 0;
  for (const it of revItems) {
    const tr = document.createElement("tr");
    const td = (text, cls) => { const c = document.createElement("td"); if (cls) c.className = cls; c.textContent = text || ""; tr.append(c); return c; };
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.dataset.gmid = it.gmid;
    td("").append(cb);
    td(it.date, "time");
    const f = td(it.name ? `${it.name} <${it.from}>` : it.from, "from");
    f.title = "правило будет для: " + it.rule_target;
    const s = td(it.subject || "(без темы)");
    if (it.link) {
      const a = document.createElement("a");
      a.href = it.link; a.target = "_blank"; a.rel = "noopener"; a.textContent = " открыть в Gmail";
      a.style.color = "var(--muted)"; a.style.fontSize = "12px";
      s.append(a);
    }
    td(it.guess ? `${FOLDER[it.guess]}${it.guess_p ? " (" + Math.round(it.guess_p * 100) + "%)" : ""}` : "—", "time");
    const act = td("");
    for (const f2 of FOLD) {
      const b = document.createElement("button");
      b.className = "btn quiet"; b.textContent = FOLDER[f2]; b.style.padding = "2px 8px";
      b.onclick = () => assign([{ gmid: it.gmid, folder: f2 }]);
      act.append(b);
    }
    tb.append(tr);
  }
}

async function assign(items) {
  revMsg("Раскладываю…");
  try {
    const r = await api("assign", { items, remember: $("revRemember").checked });
    if (!r.ok) return revMsg(r.error, "err");
    revMsg(`Готово: ${r.assigned} писем` + (r.relabeled_same_sender ? `, ещё ${r.relabeled_same_sender} писем тех же отправителей` : "") +
           (r.rules && r.rules.length ? `; правила: ${r.rules.join(", ")}` : ""), "ok");
  } catch (e) { revMsg("Локальный сервис не запущен", "err"); }
  loadReview(); loadRetrain();
}

async function loadReview() {
  try { renderReview(await api("review", { limit: 50 })); } catch (e) {}
}

function renderRetrain(r) {
  if (!r || r.error && r.decisions === undefined) { $("fbText").textContent = (r && r.error) || "сервис не запущен"; return; }
  const L = r.last;
  let txt = `Решений: ${r.decisions} (из «Требуют решения» ${r.review}, переносов в Gmail ${r.gmail}). `;
  if (r.running) txt += `Идёт дообучение (с ${r.started}), это займёт 10–15 минут…`;
  else if (L && L.error) txt += `Прошлое дообучение: ${L.error}.`;
  else if (L && L.after) {
    const pc = (x) => (x * 100).toFixed(1) + "%";
    txt += `Прошлое дообучение (${L.finished}): новый ящик ${pc(L.before.newbox.acc)} → ${pc(L.after.newbox.acc)}, ` +
           `стресс-тест ${pc(L.before.stress)} → ${pc(L.after.stress)} — ` +
           (L.applied ? "стоит." : L.passes ? "прошла проверку, можно поставить." : "не прошла проверку, осталась прежняя.");
  } else if (r.decisions < r.min) txt += `Кнопка «Дообучить» станет доступна от ${r.min} решений.`;
  if (r.error) txt += " " + r.error;
  $("fbText").textContent = txt;
  $("fbStart").disabled = r.running || r.decisions < r.min;
  $("fbApply").hidden = !(L && L.passes && !L.applied && !L.simulate);
  $("fbBack").hidden = !r.has_previous;
  if (r.running) setTimeout(loadRetrain, 15000);
}

async function loadRetrain() {
  try { renderRetrain(await api("retrain", { action: "status" })); } catch (e) {}
}

async function load() {
  try {
    renderStatus(await api("status"));
    renderRecent((await api("recent", { n: 100 })).items || []);
    renderRules((await api("rules", { action: "list" })).rules || []);
  } catch (e) {
    $("connText").textContent = "Локальный сервис не запущен (run_server.bat)";
    $("connDot").className = "dot err";
  }
}

$("connect").onclick = async () => {
  const address = $("addr").value.trim(), password = $("pw").value;
  if (!address || !password) return msg("Введите адрес и пароль приложения", "err");
  $("connect").disabled = true;
  msg("Проверяю вход в Gmail…");
  try {
    const r = await api("connect", { address, password, provider: "gmail" });
    $("pw").value = "";
    if (!r.ok) msg(r.error, "err"); else { msg("Подключено. Первая проверка — письма за последние 2 дня.", "ok"); renderStatus(r); }
  } catch (e) { msg("Локальный сервис не запущен", "err"); }
  $("connect").disabled = false;
};
$("revAll").onchange = () => { for (const c of $("revRows").querySelectorAll("input[type=checkbox]")) c.checked = $("revAll").checked; };
for (const b of document.querySelectorAll("[data-bulk]")) {
  b.onclick = () => {
    const sel = [...$("revRows").querySelectorAll("input[type=checkbox]:checked")].map((c) => ({ gmid: c.dataset.gmid, folder: b.dataset.bulk }));
    if (!sel.length) return revMsg("Отметьте письма галочками", "err");
    assign(sel);
  };
}
$("fbStart").onclick = async () => renderRetrain(await api("retrain", { action: "start" }));
$("fbApply").onclick = async () => renderRetrain(await api("retrain", { action: "apply" }));
$("fbBack").onclick = async () => {
  if (!confirm("Вернуть прежнюю модель почты?")) return;
  renderRetrain(await api("retrain", { action: "rollback" }));
};
$("bfBtn").onclick = async () => {
  const scope = $("bfScope").value;
  const mode = document.querySelector("input[name=mode]:checked");
  const move = mode && mode.value === "move";
  if (!confirm(`Разобрать ${scope === "all" ? "всю почту" : "все письма во «Входящих»"}? Письма получат метки` +
      (move ? ", а «Рассылки» и «Фишинг» уйдут из «Входящих» (включён режим «Метки и перенос»)." : "; ничего не переносится и не удаляется.") +
      " Это может занять несколько минут; уже размеченные письма пропускаются.")) return;
  const r = await api("backfill", { scope });
  if (!r.ok) return msg(r.error, "err");
  msg("Разбор запущен", "ok");
  setTimeout(load, 1500);
};
$("oauthBtn").onclick = async () => {
  try {
    const r = await api("oauth_start");
    if (!r.ok) return msg(r.error, "err");
    renderStatus(r);
  } catch (e) { msg("Локальный сервис не запущен", "err"); }
};
$("disconnect").onclick = async () => {
  if (!confirm("Отключить почту? Пароль приложения будет удалён с компьютера, метки в Gmail останутся.")) return;
  renderStatus(await api("connect", { disconnect: true }));
  msg("Отключено", "ok");
};
$("runNow").onclick = async () => {
  const r = await api("run_now");
  msg(r.ok ? "Проверка запущена" : r.error, r.ok ? "ok" : "err");
  setTimeout(load, 4000);
};
for (const r of document.querySelectorAll("input[name=mode]")) {
  r.onchange = async () => renderStatus(await api("settings", { mode: r.value }));
}
$("cleanup").onchange = async () => {
  if ($("cleanup").checked && !confirm("Включить очистку? Раз в сутки непрочитанные письма с меткой «Рассылки» старше 30 дней " +
      "без звёздочки будут перемещаться в Корзину Gmail (там они хранятся ещё 30 дней).")) { $("cleanup").checked = false; return; }
  renderStatus(await api("settings", { cleanup: $("cleanup").checked }));
};
$("rAdd").onclick = async () => {
  const match = $("rMatch").value.trim();
  if (!match) return;
  const r = await api("rules", { action: "add", match, folder: $("rFolder").value });
  if (r.error) alert(r.error); else $("rMatch").value = "";
  renderRules(r.rules || []);
};

pgIconsIn();
load();
loadReview();
loadRetrain();
setInterval(load, 30000);
