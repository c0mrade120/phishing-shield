// Контент-скрипт для Gmail (общая логика в mail_common.js).
// Опорные элементы интерфейса Gmail (классы не документированы, но стабильны годами):
//   h2.hP — тема открытой цепочки;  div.a3s — тело письма;  span.gD[email][name] — отправитель;
//   [data-message-id="#msg-f:…"] — письмо;  span.aV3 и [download_url] — имена вложений.
// Исходные заголовки берутся со страницы «Показать оригинал» (view=om) того же ящика: запрос идёт
// в сам Gmail с уже выполненным входом, наружу ничего не уходит.
function pgGmailMsg(bodyEl) {
  return bodyEl.closest(".adn") || bodyEl.closest("[data-message-id]") || document;
}

function pgGmailIk() {
  const a = document.documentElement.getAttribute("data-pg-ik");      // от gmail_main.js
  if (a) return a;
  for (const s of document.scripts) {                                   // запасной путь: текст GLOBALS
    const m = /GLOBALS=\[(?:[^,\[\]]*,){9}"([0-9a-f]{6,16})"/i.exec(s.textContent || "");
    if (m) return m[1];
  }
  return "";
}

async function pgGmailHeaders(bodyEl) {
  const msg = pgGmailMsg(bodyEl);
  const holder = msg.matches && msg.matches("[data-message-id]") ? msg : msg.querySelector("[data-message-id]");
  const idAttr = holder ? holder.getAttribute("data-message-id") || "" : "";
  const legacy = holder ? holder.getAttribute("data-legacy-message-id") || "" : "";
  const perm = idAttr.replace(/^#/, "");
  if (!perm && !legacy) return "";
  const u = (/\/mail\/u\/(\d+)/.exec(location.pathname) || [, "0"])[1];
  const ik = pgGmailIk();
  const base = `${location.origin}/mail/u/${u}/?view=om` + (ik ? `&ik=${encodeURIComponent(ik)}` : "");
  const urls = [];
  if (perm) urls.push(`${base}&permmsgid=${encodeURIComponent(perm)}`);
  if (legacy) urls.push(`${base}&th=${encodeURIComponent(legacy)}`);
  for (const url of urls) {
    try {
      const r = await fetch(url, { credentials: "include" });
      if (!r.ok) continue;
      const html = await r.text();
      const doc = new DOMParser().parseFromString(html, "text/html");
      const pre = doc.querySelector("#raw_message_text, pre.raw_message_text") || doc.querySelector("pre");
      const h = pgHeadersOf(pre ? pre.textContent : "");
      if (h) return h;
    } catch (e) { /* нет доступа — проверим без заголовков */ }
  }
  return "";
}

pgMailWatch({
  service: "gmail",
  bodySel: "div.a3s",
  isNested: (el) => !!(el.parentElement && el.parentElement.closest("div.a3s")),
  subject: () => (document.querySelector("h2.hP") || {}).innerText || "",
  sender: (bodyEl) => {
    const el = pgGmailMsg(bodyEl).querySelector("span.gD[email]");
    return el ? el.getAttribute("email") : "";
  },
  senderName: (bodyEl) => {
    const el = pgGmailMsg(bodyEl).querySelector("span.gD[email]");
    return el ? el.getAttribute("name") || el.innerText || "" : "";
  },
  attachments: (bodyEl) => {
    const msg = pgGmailMsg(bodyEl);
    const names = new Set();
    msg.querySelectorAll("span.aV3").forEach((s) => s.innerText && names.add(s.innerText.trim()));
    msg.querySelectorAll("[download_url]").forEach((el) => {
      const p = (el.getAttribute("download_url") || "").split(":");   // mime:имя:адрес
      if (p.length > 2 && p[1]) names.add(p[1]);
    });
    return [...names];
  },
  headers: pgGmailHeaders,
});
