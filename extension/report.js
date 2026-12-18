// Пункт 18 (версия 1.11): отчёт по странице — всё, что Фишинг-щит знает о вкладке, на одной странице.
const NAME = { safe: "Безопасно", notice: "Внимание", spam: "Спам", caution: "Осторожно", danger: "Опасно" };
const ICON = { safe: "shield-check", notice: "shield-alert", caution: "shield-alert", danger: "shield-x" };
const CHECK_ICON = { ok: "circle-check", warn: "circle-alert", bad: "circle-x", skip: "circle-minus" };
const LV = ["lv-safe", "lv-notice", "lv-spam", "lv-caution", "lv-danger", "lv-off"];
const $ = (x) => document.getElementById(x);
const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");
pgIconsIn();

function lvEl(tag, lv, text) {
  const e = document.createElement(tag);
  e.className = "pill lv-" + (NAME[lv] ? lv : "off");
  e.innerHTML = pgIcon(ICON[lv] || "shield", 13);
  e.append(text || NAME[lv] || lv);
  return e;
}
function row(dl, k, v, mono) {
  const dt = document.createElement("dt"); dt.textContent = k;
  const dd = document.createElement("dd"); dd.textContent = v; if (mono) dd.className = "mono";
  dl.append(dt, dd);
}

(async () => {
  const tabId = parseInt(new URLSearchParams(location.search).get("tab"), 10);
  const st = await chrome.runtime.sendMessage({ type: "report_state", tabId });
  const r = st && st.tab && st.tab.result;
  const made = new Date().toLocaleString("ru-RU");
  const addr = (st && st.tab && st.tab.url) || (st && st.url) || "—";
  const blocked = !!(st && st.url && st.url.startsWith(chrome.runtime.getURL("warning.html")));
  $("foot").textContent = `Отчёт составлен ${made} на вашем компьютере. Адрес: ${addr}` + (blocked ? ". Страница заблокирована и не загружалась." : "");
  if (!r) {
    $("vl").textContent = st && st.tab && st.tab.error ? "Сервис не запущен" : "Страница ещё не проверена";
    $("vw").textContent = "Обновите страницу и откройте отчёт снова.";
    $("linksNote").textContent = "";
    return;
  }
  // итог
  const sum = $("sum");
  sum.classList.remove(...LV); sum.classList.add(NAME[r.level] ? "lv-" + r.level : "lv-off");
  $("vi").innerHTML = pgIcon(ICON[r.level] || "shield-question", 21);
  $("vl").textContent = (NAME[r.level] || r.level) + (typeof r.risk === "number" ? ` · риск ${r.risk} из 100` : "");
  $("vd").textContent = (st.title ? st.title.slice(0, 90) + " · " : "") + (r.domain || "");
  $("vw").textContent = cap(r.why);
  $("ve").textContent = r.verdict_explain || "";
  // проверки
  for (const c of r.checks || []) {
    const li = document.createElement("li");
    const i = document.createElement("span"); i.className = "ci " + c.state; i.innerHTML = pgIcon(CHECK_ICON[c.state] || "circle-minus", 17);
    const d = document.createElement("div");
    const b = document.createElement("b"); b.textContent = c.title;
    const t = document.createElement("span"); t.className = "t"; t.textContent = cap(c.text);
    d.append(b, t); li.append(i, d); $("checks").append(li);
  }
  // форма
  if (r.form) {
    $("formBox").hidden = false;
    row($("form"), "Что просит", r.form.asks_text.join(", "));
    row($("form"), "Куда уходят данные", (r.form.dest || []).map((x) => x.text).join("; ") || "неизвестно (отправляет скрипт)");
    row($("form"), "Опасных признаков", String(r.form.issues || 0));
  }
  // OAuth
  if (r.oauth) {
    $("oauthBox").hidden = false;
    const p = document.createElement("p"); p.className = "muted"; p.style.margin = "0 0 8px";
    p.textContent = `Поставщик: ${r.oauth.provider}. Доступ получит: ${r.oauth.app || (r.oauth.app_kind === "local" ? "программа на компьютере или телефоне" : "приложение")}.`;
    $("oauth").append(p);
    const ul = document.createElement("ul"); ul.className = "list";
    for (const s of r.oauth.scopes || []) {
      const li = document.createElement("li");
      const i = document.createElement("span"); i.className = "ci " + (s.level === "high" ? "bad" : s.level === "medium" ? "warn" : "ok");
      i.innerHTML = pgIcon(s.level === "high" ? "circle-x" : s.level === "medium" ? "circle-alert" : "circle-check", 17);
      const d = document.createElement("div"); const b = document.createElement("b"); b.textContent = cap(s.text);
      const t = document.createElement("span"); t.className = "t"; t.textContent = s.s; d.append(b, t); li.append(i, d); ul.append(li);
    }
    $("oauth").append(ul);
  }
  // цепочка
  const chain = (r.redirects && r.redirects.chain) || (st.chain && st.chain.length > 1 ? st.chain : null);
  if (chain && chain.length > 1) {
    $("chainBox").hidden = false;
    const ol = document.createElement("ul"); ol.className = "list";
    chain.forEach((u, k) => {
      const li = document.createElement("li");
      const i = document.createElement("span"); i.className = "ci " + ((r.redirects && r.redirects.bad || []).some((d) => u.includes(d)) ? "bad" : "skip");
      i.innerHTML = pgIcon(k === chain.length - 1 ? "circle-check" : "chevron-right", 17);
      const d = document.createElement("div"); const t = document.createElement("span"); t.className = "mono"; t.textContent = u;
      d.append(t); li.append(i, d); ol.append(li);
    });
    $("chain").append(ol);
  }
  // скачивания
  if (st.downloads && st.downloads.length) {
    $("dlBox").hidden = false;
    for (const e of st.downloads) {
      const li = document.createElement("li");
      const i = document.createElement("span"); i.className = "ci warn"; i.innerHTML = pgIcon("download", 17);
      const d = document.createElement("div"); const b = document.createElement("b"); b.textContent = e.url;
      const t = document.createElement("span"); t.className = "t"; t.textContent = cap(e.why); d.append(b, t); li.append(i, d); $("dls").append(li);
    }
  }
  // ссылки на чужие сайты: только адреса, по ссылкам никто не переходит
  const L = st.links;
  if (blocked) { $("linksNote").textContent = "Страница заблокирована до загрузки, поэтому её ссылки не проверялись."; }
  else if (!L || !L.urls) { $("linksNote").textContent = "Список ссылок недоступен (обновите страницу)."; }
  else if (!L.urls.length) { $("linksNote").textContent = `Ссылок на другие сайты нет (всего ссылок: ${L.total}).`; }
  else {
    const res = await chrome.runtime.sendMessage({ type: "check_links", urls: L.urls });
    const list = (res && res.links) || [];
    const order = ["danger", "caution", "notice", "safe"];
    list.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
    const bad = list.filter((x) => x.level !== "safe").length;
    $("linksNote").textContent = `Всего ссылок ${L.total}, на другие сайты ${L.ext}, разных сайтов проверено ${list.length}` +
      (bad ? `, подозрительных ${bad}.` : ", подозрительных нет.");
    $("linksT").hidden = false;
    for (const x of list) {
      const tr = document.createElement("tr");
      const a = document.createElement("td"); a.className = "mono"; a.textContent = x.domain;
      const b = document.createElement("td"); b.append(lvEl("span", x.level));
      const c = document.createElement("td"); c.textContent = cap(x.why);
      tr.append(a, b, c); $("links").append(tr);
    }
  }
})();

// «Сохранить»: отчёт одним HTML-файлом (стили встроены), без отправки куда-либо
$("save").onclick = async () => {
  const css = await (await fetch("assets/ui.css")).text();
  const doc = document.documentElement.cloneNode(true);
  doc.querySelectorAll("script, link[rel=stylesheet]").forEach((n) => n.remove());
  const st = document.createElement("style"); st.textContent = css.replace(/url\([^)]*\)/g, "none");
  doc.querySelector("head").prepend(st);
  doc.querySelector("#save") && doc.querySelector("#save").remove();
  const blob = new Blob(["<!doctype html>\n" + doc.outerHTML], { type: "text/html" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "otchet-" + (($("vd").textContent.split(" · ").pop() || "stranica").replace(/[^a-z0-9а-яё.-]/gi, "_")) + ".html";
  a.click();
};
