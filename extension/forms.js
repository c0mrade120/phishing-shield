// Пункт 9 плана (версия 1.10): анализ форм входа, регистрации и оплаты.
// Смотрит только на устройство формы: какие поля есть, куда она отправляется, есть ли скрытые поля
// и кнопки «Войти через …». Введённые значения не читаются и никуда не отправляются.
// Результат: объект page.forms для сервиса (common/form_check.py) или null, если полей для данных нет.
//   asks   какие данные просит страница: password, card, cvv, expiry, pin, otp, passport, snils, inn,
//          birth, phone, email, seed, codeword
//   dest   куда уходят данные: [{u: адрес, how: "form"|"mailto"|"same"}]
//   codes  находки (пояснения на стороне сервиса):
//          http_form       поля для пароля или карты на странице без HTTPS
//          http_action     форма с защищённой страницы отправляется по незащищённому адресу http://
//          hidden_autofill невидимое поле, которое браузер сам заполнит сохранённой картой, телефоном или адресом
//          card_with_code  номер карты и код из СМС на одной странице
//          card_pin        страница просит ПИН-код карты
//          seed_words      страница просит секретную фразу кошелька
//   oauth  кнопки «Войти через …»: [{p: поставщик, u: куда ведёт}]
//   ctx    подписи формы входа (заголовки, подписи полей, текст кнопки) до 300 символов: сервис ищет в них чужой бренд
function pgFormInfo() {
  const base = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
  const me = base(location.hostname);
  const abs = (u) => { try { return new URL(u, location.href).href; } catch { return ""; } };
  const vis = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    if (r.right < -100 || r.bottom < -100 || r.left > innerWidth + 2000) return false;
    const s = getComputedStyle(el);
    return s.display !== "none" && s.visibility !== "hidden" && parseFloat(s.opacity || "1") > 0.05;
  };
  const attr = (el) => ((el.name || "") + " " + (el.id || "") + " " + (el.placeholder || "") + " " +
                        (el.getAttribute("autocomplete") || "") + " " + (el.getAttribute("aria-label") || "") + " " +
                        ((el.labels && el.labels[0] && el.labels[0].innerText) || "")).toLowerCase().slice(0, 300);

  const inputs = [...document.querySelectorAll("input, textarea, select")]
    .filter((el) => !["hidden", "submit", "button", "image", "reset", "checkbox", "radio", "file", "range", "color"].includes(el.type))
    .slice(0, 300);
  // метки inject.js: кому скрипт отправил пароль или карту и какие окна открыли кнопки «Войти через …»
  const docEl = document.documentElement;
  const exfil = (docEl.getAttribute("data-pg-exfil") || "").split(",").filter(Boolean).slice(0, 5);
  const popups = (docEl.getAttribute("data-pg-oauthpop") || "").split("\n").filter(Boolean).slice(0, 3)
    .map((l) => { const i = l.indexOf("|"); return { p: l.slice(0, i), u: l.slice(i + 1), how: "popup" }; });
  if (!inputs.length) return popups.length ? { v: 1, asks: [], dest: [], codes: [], oauth: popups } : null;
  const visible = inputs.filter(vis);
  const asks = new Set();
  const RX = {
    card:     /cc-number|card.?num|cardnumber|номер карты|номер банковской карты|card number|\bpan\b/,
    cvv:      /cvv|cvc|cvv2|cvc2|csc|cc-csc|security code|код безопасности|трёхзначн|трехзначн/,
    expiry:   /cc-exp|expir|exp.?date|срок действия|mm\s*\/\s*yy|мм\s*\/\s*гг|месяц\s*\/\s*год/,
    pin:      /\bpin\b|pin.?code|пин-?код|(^|[^а-яё])пин([^а-яё]|$)/,
    otp:      /one-time-code|\botp\b|\bsms\b|смс|код из|код подтвержд|verification code|confirm.?code|\b2fa\b|одноразов/,
    passport: /passport|паспорт|серия и номер|номер паспорта|кем выдан|код подразделения/,
    snils:    /снилс|snils/,
    inn:      /(^|[^а-яё])инн([^а-яё]|$)|\binn\b|taxpayer/,
    birth:    /birth|bday|дата рождения|рожден/,
    phone:    /phone|телефон|\btel\b|mobile|мобильн/,
    email:    /e-?mail|почт/,
    codeword: /кодовое слово|секретное слово|секретный вопрос|codeword|secret word/,
    seed:     /seed|mnemonic|recovery phrase|secret phrase|сид-?фраз|мнемони|секретн\S* фраз|фраз\S* восстановлен/,
  };
  for (const el of inputs) {
    const a = attr(el);
    if (el.type === "password") {
      // ПИН-код карты чаще всего — поле пароля на 4 цифры рядом с номером карты
      if (RX.pin.test(a) || (el.maxLength === 4 && /card|карт/.test(a))) asks.add("pin"); else asks.add("password");
      continue;
    }
    if (el.type === "email") asks.add("email");
    if (el.type === "tel") asks.add("phone");
    for (const [k, re] of Object.entries(RX)) if (re.test(a)) asks.add(k);
  }
  // код из СМС часто — 4–6 отдельных клеток по одной цифре
  const oneDigit = visible.filter((el) => el.maxLength === 1 && (el.inputMode === "numeric" || el.type === "tel" || el.type === "number"));
  if (oneDigit.length >= 4 && oneDigit.length <= 8) asks.add("otp");
  // секретная фраза кошелька: 12 или 24 одинаковых поля для слов
  const words = visible.filter((el) => el.tagName === "INPUT" && el.type === "text" && /word|слов/.test(attr(el)));
  if (words.length >= 12) asks.add("seed");
  // «телефон» и «почта» по одним только названиям полей слишком часто путаются с подписями: оставляем, если поле видно
  if (!asks.size) return popups.length ? { v: 1, asks: [], dest: [], codes: [], oauth: popups } : null;

  const info = { v: 1, asks: [...asks], dest: [], codes: [], oauth: [...popups] };
  if (exfil.length) info.exfil = exfil;
  const sensitive = asks.has("password") || asks.has("card") || asks.has("cvv") || asks.has("pin") || asks.has("seed");

  // куда уходят формы с важными полями
  const forms = new Set();
  for (const el of inputs) if (el.form && (el.type === "password" || /card|cc-|cvv|cvc|карт/.test(attr(el)))) forms.add(el.form);
  for (const f of [...forms].slice(0, 5)) {
    const raw = (f.getAttribute("action") || "").trim();
    if (raw.toLowerCase().startsWith("mailto:")) info.dest.push({ u: raw.slice(0, 200), how: "mailto" });
    else if (!raw || raw === "#" || raw.toLowerCase().startsWith("javascript:")) info.dest.push({ u: location.href.slice(0, 300), how: "same" });
    else info.dest.push({ u: abs(raw).slice(0, 300), how: "form" });
  }
  // поля без формы: данные отправит скрипт (это видно только при отправке, см. inject.js)
  if (!forms.size && sensitive) info.dest.push({ u: location.href.slice(0, 300), how: "same" });

  const local = /^(localhost|127\.|10\.|192\.168\.)|\.local$/.test(location.hostname);
  if (sensitive && location.protocol === "http:" && !local) info.codes.push("http_form");
  if (location.protocol === "https:" && info.dest.some((d) => d.how === "form" && d.u.startsWith("http:"))) info.codes.push("http_action");

  // невидимые поля, которые браузер заполнит сам (автозаполнение сохранённой карты, телефона, адреса).
  // Поля-ловушки для спам-ботов (website, url, honeypot) обычны на честных сайтах: их не считаем.
  const AUTO = /^(cc-|tel|email|street-address|address-line|postal-code|bday|name$|given-name|family-name)/;
  // Скрытое поле считается, только если в той же форме есть видимые поля: целиком скрытые формы
  // («Заказать звонок» в ещё не открытом окне) встречаются почти на каждом сайте.
  const hiddenAuto = inputs.filter((el) => !vis(el) && el.form && AUTO.test((el.getAttribute("autocomplete") || "").toLowerCase().trim()) &&
                                           !/honey|hp_|website|url|bot|trap/i.test((el.name || "") + (el.id || "")) &&
                                           [...el.form.elements].some((x) => x !== el && x.tagName === "INPUT" &&
                                             !["hidden", "submit", "button", "checkbox", "radio"].includes(x.type) && vis(x)));
  if (hiddenAuto.length && visible.length >= 1 &&
      hiddenAuto.some((el) => /^cc-|^tel|^street|^address|^postal/.test(el.getAttribute("autocomplete").toLowerCase()))) {
    info.codes.push("hidden_autofill");
    info.hidden_auto = [...new Set(hiddenAuto.map((el) => el.getAttribute("autocomplete").toLowerCase().trim()))].slice(0, 6);
  }
  if (asks.has("card") && asks.has("otp")) info.codes.push("card_with_code");
  if (asks.has("pin") && (asks.has("card") || asks.has("cvv"))) info.codes.push("card_pin");
  if (asks.has("seed")) info.codes.push("seed_words");

  // кнопки «Войти через Google / VK / Яндекс / Госуслуги …»
  const OAUTH = /(войти|вход|продолжить|авторизоваться|зарегистрироваться|sign ?in|log ?in|continue|sign ?up)\s+(через|с помощью|с|with|using|via)\s+(google|гугл|vk ?id|vk|вконтакте|яндекс( id)?|yandex( id)?|mail\.?ru|почт\S* mail|госуслуг\S*|сбер ?id|сбер\S*|т-?банк\S*|т-?id|apple|facebook|microsoft|telegram|телеграм|одноклассник\S*|ok)/i;
  let n = 0;
  for (const el of document.querySelectorAll("a, button, [role=button], div[onclick], span[onclick]")) {
    if (++n > 3000 || info.oauth.length >= 6) break;
    const t = ((el.innerText || "") + " " + (el.getAttribute("aria-label") || "") + " " + (el.getAttribute("title") || "")).trim().slice(0, 80);
    const m = OAUTH.exec(t);
    if (!m || !vis(el)) continue;
    const href = el.tagName === "A" ? el.href : (el.closest("a[href]") || {}).href || "";
    info.oauth.push({ p: m[3].toLowerCase(), u: /^https?:/i.test(href) ? href.slice(0, 300) : "" });
  }

  // заголовки формы входа рядом с полем пароля (кнопки и подписи полей не берём: там «Войти через Google»
  // и «код из Google Authenticator» на честных сайтах)
  const pw = inputs.find((el) => el.type === "password" && vis(el));
  if (pw) {
    let box = pw.form || pw.parentElement;
    for (let i = 0; i < 4 && box && box.parentElement && (box.innerText || "").length < 120; i++) box = box.parentElement;
    const bits = [];
    if (box) {
      for (const el of box.querySelectorAll("h1, h2, h3, h4, legend")) {
        const t = (el.innerText || el.value || "").trim();
        if (t && t.length < 80 && !OAUTH.test(t)) bits.push(t);
        if (bits.join(" ").length > 300) break;
      }
      const prev = box.previousElementSibling;
      if (prev && /^H[1-4]$/.test(prev.tagName)) bits.unshift((prev.innerText || "").trim());
    }
    info.ctx = bits.join(" | ").slice(0, 300);
  }
  info.n_visible = visible.length;
  return info;
}
