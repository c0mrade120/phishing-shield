// Контент-скрипт для Почты Mail.ru (e.mail.ru, общая логика в mail_common.js).
// Опорные элементы интерфейса (классы не документированы; на случай смены оформления есть запасные):
//   .letter-body — тело открытого письма;  h2.thread-subject — тема;
//   .letter-contact[title] — отправитель (имя в тексте, адрес в атрибуте title).
// Исходные заголовки: пробуем страницу «Служебные заголовки» того же ящика. Если её адрес не подошёл,
// проверка идёт без них (имя и адрес отправителя, вложения, ссылки, текст).
function pgMailruLetter(bodyEl) {
  return bodyEl.closest('.letter, .thread__letter, [class*="letter_"], .b-letter') || document;
}

function pgMailruContact(bodyEl) {
  return pgMailruLetter(bodyEl).querySelector(
    '.letter__author .letter-contact[title], .letter-contact[title], [data-contact-informer-email]');
}

async function pgMailruHeaders() {
  // идентификатор письма — в адресе страницы: /inbox/0:17000000000000000000:0/
  const m = /\/(?:[\w-]+\/)*?(\d+:\d+:\d+|\d{10,})\/?/.exec(location.pathname);
  if (!m) return "";
  const id = m[1], short = id.split(":")[1] || id;
  const urls = [`/cgi-bin/getmsg?id=${encodeURIComponent(id)}&mode=source&notype=1`,
                `/cgi-bin/getmsg?id=${encodeURIComponent(short)}&mode=source&notype=1`];
  for (const u of urls) {
    try {
      const r = await fetch(location.origin + u, { credentials: "include" });
      if (!r.ok) continue;
      let txt = await r.text();
      if (/<html|<body|<pre/i.test(txt.slice(0, 2000))) {
        const doc = new DOMParser().parseFromString(txt, "text/html");
        txt = (doc.querySelector("pre") || doc.body || {}).textContent || "";
      }
      const h = pgHeadersOf(txt);
      if (h) return h;
    } catch (e) { /* проверим без заголовков */ }
  }
  return "";
}

pgMailWatch({
  service: "mailru",
  bodySel: '.letter-body, [class*="letter-body__body"], .b-letter__body',
  isNested: (el) => !!(el.parentElement &&
    el.parentElement.closest('.letter-body, [class*="letter-body__body"], .b-letter__body')),
  subject: () => {
    const el = document.querySelector('h2.thread-subject, .thread-subject, .thread__subject, .b-letter__head__subj__text');
    return el ? el.innerText : document.title.replace(/\s*[-–—]\s*Почта Mail.*$/i, "");
  },
  sender: (bodyEl) => {
    const el = pgMailruContact(bodyEl);
    if (!el) return "";
    return el.getAttribute("data-contact-informer-email") || el.getAttribute("title") || "";
  },
  senderName: (bodyEl) => {
    const el = pgMailruContact(bodyEl);
    return el ? (el.innerText || "").trim() : "";
  },
  attachments: (bodyEl) => {
    const letter = pgMailruLetter(bodyEl);
    const names = new Set();
    letter.querySelectorAll('[class*="attach"] [title], [class*="attach"][title], [class*="attach"] a[download]')
      .forEach((el) => {
        const n = (el.getAttribute("title") || el.getAttribute("download") || "").trim();
        if (/\.[a-z0-9]{2,5}$/i.test(n)) names.add(n);
      });
    return [...names];
  },
  headers: pgMailruHeaders,
});
