// Признаки страницы для проверки на фишинг (используют content.js и scripts/21_page_rules_eval.py).
// Возвращает только служебные признаки: текст страницы и введённые данные не собираются.

// Поддельные элементы интерфейса (версия 1.3). Возвращает список кодов:
//   bitb               нарисованное «окно браузера» с адресом входа известного сервиса и полем пароля
//   scareware          страница-пугалка: «компьютер заражён, не закрывайте, позвоните»
//   clickfix           «нажмите Win+R и Ctrl+V», когда страница что-то положила в буфер обмена
//   invisible_overlay  невидимый слой на весь экран, перехватывающий нажатия
//   fake_close         крестик, который на самом деле ссылка на другой сайт
//   dead_close         крестик, на который нельзя нажать (перекрыт или отключён)
function pgFakeElements(hasPassword, behaviors) {
  const out = [];
  const base = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
  const me = base(location.hostname);
  const vw = innerWidth, vh = innerHeight;
  const text = (document.body ? document.body.innerText || "" : "").slice(0, 8000);
  const low = text.toLowerCase();

  // 1) «браузер в браузере»: адрес входа написан текстом внутри страницы
  if (hasPassword) {
    const LOGIN = /^\s*(https?:\/\/)?(accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|(www\.)?facebook\.com\/login|appleid\.apple\.com|steamcommunity\.com\/(openid|login)|id\.vk\.(com|ru)|oauth\.vk\.com|passport\.yandex\.(ru|com)|oauth\.yandex\.ru|esia\.gosuslugi\.ru|online\.sberbank\.ru|id\.tbank\.ru|account\.mail\.ru)/i;
    let n = 0;
    for (const el of document.querySelectorAll("div, span, p, td, input[readonly], input[disabled]")) {
      if (++n > 4000) break;
      if (el.childElementCount) continue;
      const t = el.tagName === "INPUT" ? el.value : el.textContent;
      if (!t || t.length > 160) continue;
      const m = LOGIN.exec(t);
      if (m && base(m[2].split("/")[0]) !== me) { out.push("bitb"); break; }
    }
  }

  // 2) страница-пугалка: нужно не меньше трёх групп слов из четырёх
  const groups = [
    /вирус|троян|заражен|заражён|шпионск|virus|trojan|infected|malware|spyware/,
    /позвоните|звоните|call (us |now|support|immediately)|toll[- ]free|helpline|горяч(ая|ую) лини/,
    /windows defender|microsoft support|защитник windows|поддержк\S* (microsoft|windows|apple)|apple support|security (alert|warning)|предупреждение (системы )?безопасности/,
    /не закрывайте|не выключайте|не перезагружайте|do not (close|restart|shut|ignore)|компьютер (был )?заблокирован|has been (locked|blocked)/,
  ];
  if (groups.filter((g) => g.test(low)).length >= 3) out.push("scareware");

  // 3) ClickFix: инструкция «Win+R, Ctrl+V» и запись в буфер обмена
  const wroteClip = document.documentElement.hasAttribute("data-pg-clipw") ||
                    behaviors.includes("clip_write_silent");
  if (wroteClip && /win(dows)?\s*(\+|key\s*\+|и)\s*r\b/i.test(text) && /ctrl\s*\+\s*v/i.test(text)) out.push("clickfix");

  // 3б) пункт 13: страница выманивает разрешение на уведомления («нажмите Разрешить, если вы не робот»)
  if ((behaviors.includes("notif_onload") || behaviors.includes("notif_req")) &&
      /(нажмите|жмите|click|tap|press)\s*[«"']?\s*(разрешить|allow)/i.test(text) &&
      /робот|robot|подтверд|confirm|verify|продолж|continue|смотр|watch|скача|download|видео|video|возраст|age|18/i.test(low)) out.push("notif_bait");

  // 4) невидимый слой поверх страницы
  const opacityOf = (el) => { let o = 1; for (let e = el; e && e !== document.documentElement; e = e.parentElement) o *= parseFloat(getComputedStyle(e).opacity || "1"); return o; };
  const top = document.elementFromPoint(vw / 2, vh / 2);
  if (top && top !== document.body && top !== document.documentElement) {
    const r = top.getBoundingClientRect();
    const cs = getComputedStyle(top);
    const covers = r.width * r.height >= vw * vh * 0.7;
    const floating = cs.position === "fixed" || cs.position === "absolute";
    // Затемнение под всплывающим окном и слой согласия на cookie есть на честных сайтах (проверка на живых
    // сайтах дала ложное срабатывание), поэтому считаем только слой, который ведёт на ДРУГОЙ сайт:
    // ссылку с чужим адресом или iframe с чужого домена.
    let clickable = false;
    try {
      const link = top.tagName === "IFRAME" ? top.src : (top.closest("a[href]") || {}).href;
      clickable = !!link && /^https?:/i.test(link) && base(new URL(link).hostname) !== me;
    } catch {}
    const empty = !(top.innerText || "").trim() && !top.querySelector("img, video, canvas, svg") &&
                  (cs.backgroundColor === "rgba(0, 0, 0, 0)" || cs.backgroundColor === "transparent") && cs.backgroundImage === "none";
    if (covers && floating && clickable && (opacityOf(top) < 0.1 || (empty && top.tagName !== "IFRAME"))) out.push("invisible_overlay");
  }

  // 4б) пункты 15–16 (версия 1.11): невидимые рамки и скрытые проигрыватели
  //   clickjack_iframe    почти прозрачная рамка с другого сайта размером с кнопку и больше, которую можно нажать
  //   hidden_player       видео/звук играет (или стоит autoplay), а проигрыватель не виден
  //   hidden_frames_many  5 и больше скрытых рамок видеоплееров и рекламы с других сайтов
  const hostB = (u) => { try { return base(new URL(u, location.href).hostname); } catch { return ""; } };
  const hiddenEl = (el) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width < 4 || r.height < 4 || cs.display === "none" || cs.visibility === "hidden" || opacityOf(el) < 0.05 ||
           r.right < -50 || r.bottom < -50 || r.left > vw + 50 || r.top > Math.max(document.documentElement.scrollHeight, vh) + 50;
  };
  let hiddenPlayers = 0, hiddenFrames = 0;
  for (const f of [...document.querySelectorAll("iframe[src]")].slice(0, 60)) {
    const h = hostB(f.src);
    if (!h || h === me) continue;
    const r = f.getBoundingClientRect();
    const cs = getComputedStyle(f);
    const op = opacityOf(f);
    if (op < 0.1 && r.width >= 40 && r.height >= 20 && cs.pointerEvents !== "none" && cs.visibility !== "hidden" && cs.display !== "none" &&
        r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw) {
      if (!out.includes("clickjack_iframe")) out.push("clickjack_iframe");
    }
    const player = /youtube\.com\/embed|youtube-nocookie|rutube\.ru\/play|vk\.com\/video_ext|vkvideo\.ru|dzen\.ru\/embed|player\.vimeo|dailymotion\.com\/embed|ok\.ru\/videoembed|twitch\.tv/i.test(f.src);
    // только проигрыватели видео: скрытые рамки счётчиков и рекламы есть почти на каждом сайте (замер шага 53: 0,47%)
    if (hiddenEl(f) && player) {
      hiddenFrames++;
      if (player && /autoplay=(1|true)/i.test(f.src)) hiddenPlayers++;
    }
  }
  // видео считаем спрятанным, только если оно крошечное или прозрачное, но при этом отображается:
  // ролики в закрытых слайдах карусели (display:none, за краем экрана) есть на многих честных сайтах
  for (const m of [...document.querySelectorAll("video")].slice(0, 30)) {
    const playing = !m.paused && !m.ended && m.currentTime > 0;     // действительно играет, а не просто autoplay
    const r = m.getBoundingClientRect();
    const cs = getComputedStyle(m);
    const shown = cs.display !== "none" && cs.visibility !== "hidden";
    if (playing && shown && ((r.width < 4 || r.height < 4) && m.offsetParent !== null || opacityOf(m) < 0.05)) hiddenPlayers++;
  }
  if (hiddenPlayers) out.push("hidden_player");
  if (hiddenFrames >= 3) out.push("hidden_frames_many");

  // 5) крестики «закрыть»
  const CLOSE_TXT = /^(×|✕|✖|✗|x|х|закрыть|close|skip|пропустить)$/i;
  const cands = [];
  let scanned = 0;
  for (const el of document.querySelectorAll('[class*="close" i], [id*="close" i], [aria-label*="close" i], [aria-label*="закрыть" i], [title*="закрыть" i], button, a, span, div')) {
    if (cands.length >= 40 || ++scanned > 5000) break;
    const named = /close|закрыть/i.test((el.className && el.className.baseVal !== undefined ? el.className.baseVal : el.className || "") + " " + (el.id || "") + " " + (el.getAttribute("aria-label") || ""));
    if (!named && el.childElementCount > 1) continue;      // текст больших блоков не читаем: это дорого
    const t = (el.textContent || "").trim();
    if (!named && !(t.length <= 10 && CLOSE_TXT.test(t))) continue;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8 || r.width > 140 || r.height > 70) continue;
    if (r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw) continue;
    const cs = getComputedStyle(el);
    if (cs.visibility === "hidden" || cs.display === "none" || opacityOf(el) < 0.2) continue;
    cands.push([el, r, cs]);
  }
  for (const [el, r, cs] of cands) {
    const a = el.closest("a[href]");
    if (a && /^https?:/i.test(a.href)) {
      try { if (base(new URL(a.href).hostname) !== me && !out.includes("fake_close")) out.push("fake_close"); } catch {}
    }
    // нельзя нажать: отключены события мыши или крестик перекрыт другим элементом
    const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
    const covered = hit && hit !== el && !el.contains(hit) && !hit.contains(el);
    if ((cs.pointerEvents === "none" || covered) && !out.includes("dead_close")) {
      // учитываем только крестики всплывающих окон: сам крестик или его контейнер «висит» поверх страницы
      let floating = false;
      for (let e = el; e && e !== document.body; e = e.parentElement) {
        const p = getComputedStyle(e).position;
        if (p === "fixed" || p === "absolute") { floating = true; break; }
      }
      if (floating) out.push("dead_close");
    }
  }
  return out;
}

// Числовой «отпечаток» страницы для нейросети по содержимому (версия 1.7, scripts/42–44, common/page_model.py).
// Только числа и флаги: какие группы слов встречаются, сколько полей, ссылок, скриптов и т.п.
// Сам текст страницы не отправляется; brand_text — заголовок, название сайта, первый заголовок h1
// и подписи логотипов (до 300 символов) для поиска чужого бренда на стороне сервиса.
const PG_LEX = {
  lx_login:    /войти|вход в|авториз|логин|пароль|sign in|log in|login|password/g,
  lx_card:     /номер карты|данные карты|card number|cvv|cvc|cvv2|срок действия|expir|держател/g,
  lx_code:     /код из смс|смс[- ]код|sms[- ]?код|код подтвержден|одноразов|verification code|one[- ]time|otp/g,
  lx_payout:   /выплат|компенсац|пособи|начислен|получить деньги|получения средств|вознагражд|возврат средств|refund|cashback|кэшбэк/g,
  lx_urgent:   /срочно|немедленно|в течение (24|48|1|2|3) |заблокир|приостановл|ограничен|подтвердите|подтверждени|verify|suspend|unusual|locked|истека|последн(ий|ее) (день|предупрежд)/g,
  lx_prize:    /выигр|приз|подар|розыгрыш|бонус|победител|winner|congratulat|free gift|акци[яи] заверш/g,
  lx_deliver:  /посылк|доставк|трек[- ]?номер|отправлени|получател|delivery|parcel|shipment|tracking/g,
  lx_docs:     /паспорт|снилс|инн |госуслуг|персональн|social security|ssn|date of birth|дата рождения/g,
  lx_crypto:   /кошел[её]к|seed|сид[- ]фраз|bitcoin|usdt|wallet|crypto|метамаск|metamask|trust wallet/g,
  lx_pay:      /оплат|оплачив|перевод|pay |payment|списан|комисси/g,
  lx_bank:     /банк|bank|счёт|счет|account/g,
  lx_legal:    /политик\S* конфиденц|privacy policy|пользовательск\S* соглашени|terms of (use|service)|оферт|cookie|куки/g,
  lx_company:  /огрн|инн \d|лицензи|юридическ|реквизит|ооо |пао |ао «|copyright|©|all rights reserved|все права защищены/g,
  lx_contact:  /8[ -]?800|\+7[ (]|телефон|контакт|contact us|support|поддержк/g,
  lx_nav:      /каталог|корзин|новости|о компании|о нас|about us|блог|blog|вакансии|careers|помощь|help/g,
  lx_tg:       /telegram|телеграм|t\.me|whatsapp|ватсап|оператор/g,
};

function pgPageFeatures(info) {
  const f = {};
  const vis = (el) => { const r = el.getBoundingClientRect(); return r.width > 2 && r.height > 2; };
  const base = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
  const me = base(location.hostname);
  const hostOf = (u) => { try { return base(new URL(u, location.href).hostname); } catch { return ""; } };
  const text = ((document.body && document.body.innerText) || "").slice(0, 30000);
  const low = text.toLowerCase();
  f.text_len = text.length;
  f.n_words = (low.match(/[a-zа-яё0-9]+/g) || []).length;
  f.cyr_ratio = text.length ? Math.round(((text.match(/[а-яё]/gi) || []).length / text.length) * 100) / 100 : 0;
  for (const [k, re] of Object.entries(PG_LEX)) f[k] = Math.min((low.match(re) || []).length, 50);

  const inputs = [...document.querySelectorAll("input, select, textarea")].filter((el) => el.type !== "hidden");
  const attr = (el) => ((el.name || "") + " " + (el.id || "") + " " + (el.placeholder || "") + " " +
                        (el.getAttribute("autocomplete") || "") + " " + (el.getAttribute("aria-label") || "")).toLowerCase();
  f.n_inputs = inputs.length;
  f.n_inputs_vis = inputs.filter(vis).length;
  f.n_password = inputs.filter((el) => el.type === "password").length;
  f.has_card = info.has_card ? 1 : 0;
  f.has_cvv = inputs.some((el) => /cvv|cvc|csc|security code|cc-csc/.test(attr(el))) ? 1 : 0;
  f.has_expiry = inputs.some((el) => /exp|срок|mm\s*\/\s*yy|мм\s*\/\s*гг|cc-exp/.test(attr(el))) ? 1 : 0;
  f.has_otp = inputs.some((el) => /otp|sms|смс|one-time-code|код/.test(attr(el)) ||
                                  ((el.maxLength >= 4 && el.maxLength <= 6) && el.inputMode === "numeric")) ? 1 : 0;
  f.has_tel = inputs.some((el) => el.type === "tel" || /phone|телефон|tel/.test(attr(el))) ? 1 : 0;
  f.has_email_in = inputs.some((el) => el.type === "email" || /e-?mail|почт/.test(attr(el))) ? 1 : 0;
  f.has_docs_in = inputs.some((el) => /passport|паспорт|снилс|snils|inn|инн|birth|рожд/.test(attr(el))) ? 1 : 0;
  f.n_hidden_in = document.querySelectorAll('input[type="hidden"]').length;

  const forms = [...document.querySelectorAll("form")];
  f.n_forms = forms.length;
  let fExt = 0, fEmpty = 0, fPhp = 0, fMail = 0, fGet = 0;
  for (const fm of forms.slice(0, 20)) {
    const a = (fm.getAttribute("action") || "").trim();
    if (!a || a === "#") fEmpty++;
    else if (a.toLowerCase().startsWith("mailto:")) fMail++;
    else {
      if (/\.php(\?|$)/i.test(a)) fPhp++;
      const h = hostOf(a);
      if (h && h !== me) fExt++;
    }
    if ((fm.getAttribute("method") || "get").toLowerCase() === "get") fGet++;
  }
  Object.assign(f, { forms_ext: fExt, forms_empty: fEmpty, forms_php: fPhp, forms_mailto: fMail, forms_get: fGet });
  f.n_buttons = document.querySelectorAll('button, input[type="submit"], input[type="button"]').length;

  let n = 0, ext = 0, empty = 0, uniq = new Set();
  for (const a of document.querySelectorAll("a")) {
    if (++n > 1000) break;
    const raw = (a.getAttribute("href") || "").trim();
    if (!raw || raw === "#" || raw.toLowerCase().startsWith("javascript:")) { empty++; continue; }
    if (!/^https?:/i.test(a.href)) continue;
    const h = hostOf(a.href);
    if (h !== me) { ext++; uniq.add(h); }
  }
  f.n_a = n; f.a_ext = ext; f.a_empty = empty; f.a_ext_domains = uniq.size;
  f.a_ext_ratio = n ? Math.round((ext / n) * 100) / 100 : 0;
  f.a_empty_ratio = n ? Math.round((empty / n) * 100) / 100 : 0;

  const scripts = [...document.querySelectorAll("script")];
  const sExt = scripts.filter((s) => s.src && hostOf(s.src) !== me).length;
  f.n_scripts = scripts.length; f.scripts_ext = sExt; f.scripts_inline = scripts.filter((s) => !s.src).length;
  const imgs = [...document.querySelectorAll("img")];
  f.n_img = imgs.length; f.img_ext = imgs.filter((i) => i.src && /^https?:/i.test(i.src) && hostOf(i.src) !== me).length;
  f.n_css = document.querySelectorAll('link[rel~="stylesheet" i], style').length;
  const ifr = [...document.querySelectorAll("iframe")];
  f.n_iframe = ifr.length; f.iframe_hidden = ifr.filter((x) => !vis(x)).length;
  f.n_meta = document.querySelectorAll("meta").length;
  f.has_desc = document.querySelector('meta[name="description" i]') ? 1 : 0;
  f.has_og = document.querySelector('meta[property^="og:"]') ? 1 : 0;
  f.has_viewport = document.querySelector('meta[name="viewport" i]') ? 1 : 0;
  f.has_canonical = document.querySelector('link[rel="canonical" i]') ? 1 : 0;
  const icon = document.querySelector('link[rel~="icon" i], link[rel="shortcut icon" i], link[rel="apple-touch-icon" i]');
  f.has_favicon = icon ? 1 : 0;
  f.favicon_ext = icon && hostOf(icon.getAttribute("href")) && hostOf(icon.getAttribute("href")) !== me ? 1 : 0;
  f.n_nav = document.querySelectorAll("nav, header, footer, [role=navigation]").length;
  f.n_h = document.querySelectorAll("h1, h2, h3").length;
  f.n_dom = Math.min(document.getElementsByTagName("*").length, 20000);
  f.has_title = document.title ? 1 : 0;
  f.title_host_match = (() => {   // доля латинских слов заголовка, встречающихся в адресе сайта
    const w = (document.title.toLowerCase().match(/[a-z0-9]{3,}/g) || []);
    return w.length ? Math.round(w.filter((x) => location.hostname.includes(x)).length / w.length * 100) / 100 : -1;
  })();
  f.is_https = location.protocol === "https:" ? 1 : 0;
  f.path_depth = location.pathname.split("/").filter(Boolean).length;

  const h1 = document.querySelector("h1");
  const meta = document.querySelector('meta[property="og:site_name"], meta[name="application-name"]');
  const logos = [...document.querySelectorAll("img, svg")].filter((el) =>
    /logo|логотип/i.test((el.getAttribute("alt") || "") + " " + (el.getAttribute("class") || "") + " " +
                        (el.getAttribute("id") || "") + " " + (el.getAttribute("src") || ""))).slice(0, 3);
  const brand_text = [document.title, meta ? meta.content : "", h1 ? h1.innerText : "",
                      ...logos.map((el) => el.getAttribute("alt") || "")].filter(Boolean).join(" | ");
  return { v: 1, f, brand_text: brand_text.slice(0, 300) };
}

function pgPageInfo() {
  const CARD_SEL = 'input[autocomplete="cc-number"], input[name*="card" i], input[id*="card" i], ' +
                   'input[name*="cc-number" i], input[name*="cardnumber" i], input[placeholder*="номер карты" i], ' +
                   'input[placeholder*="card number" i]';
  const abs = (u) => { try { return new URL(u, location.href).href; } catch { return ""; } };
  // «site.example.ru» и «example.ru» считаем одним сайтом (сравниваем два последних уровня)
  const baseHost = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
  const isHidden = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 2 || r.height <= 2) return true;
    const s = getComputedStyle(el);
    return s.display === "none" || s.visibility === "hidden" || s.opacity === "0";
  };

  const pw = [...document.querySelectorAll('input[type="password"]')];
  const cards = [...document.querySelectorAll(CARD_SEL)].filter((el) => el.type !== "hidden");
  const info = { has_password: pw.length > 0, has_card: cards.length > 0 };
  // поведение скриптов (метки ставит inject.js) и поддельные элементы — проверяются на любой странице
  const beh = (document.documentElement.getAttribute("data-pg-beh") || "").split(",").filter(Boolean);
  let fakes = [];
  try { fakes = pgFakeElements(info.has_password, beh); } catch (e) {}
  const ci = fakes.indexOf("clickfix");
  if (ci >= 0) { fakes.splice(ci, 1); beh.push("clickfix"); }
  if (beh.length) info.behaviors = beh;
  if (fakes.length) info.fakes = fakes;
  if (!info.has_password && !info.has_card) return info;   // остальное нужно только там, где просят данные

  // куда уходят формы с паролем или картой
  const forms = new Set();
  for (const el of [...pw, ...cards]) if (el.form) forms.add(el.form);
  info.form_actions = [...forms].slice(0, 5).map((f) => {
    const a = (f.getAttribute("action") || "").trim();
    if (a.toLowerCase().startsWith("mailto:")) return a.slice(0, 200);
    return a ? abs(a) : location.href;   // без action форма отправляется на тот же адрес
  });

  // бренд: заголовок, название сайта, подписи логотипов, иконка
  info.title = (document.title || "").slice(0, 200);
  const meta = document.querySelector('meta[property="og:site_name"], meta[name="application-name"]');
  info.site_name = meta ? (meta.content || "").slice(0, 100) : "";
  const logos = [...document.querySelectorAll("img, svg")].filter((el) => {
    const s = ((el.getAttribute("alt") || "") + " " + (el.getAttribute("class") || "") + " " +
               (el.getAttribute("id") || "") + " " + (el.getAttribute("src") || "")).toLowerCase();
    return s.includes("logo") || s.includes("логотип");
  }).slice(0, 5);
  info.logo_text = logos.map((el) =>
    [el.getAttribute("alt"), el.getAttribute("title"), el.getAttribute("aria-label"),
     (el.getAttribute("src") || "").split("?")[0].split("/").pop()].filter(Boolean).join(" ")).join(" ").slice(0, 300);
  const icon = document.querySelector('link[rel~="icon" i], link[rel="shortcut icon" i], link[rel="apple-touch-icon" i]');
  info.favicon = icon ? abs(icon.getAttribute("href")).slice(0, 300) : "";

  // скрытые iframe и ссылки на другие сайты
  info.hidden_iframes = [...document.querySelectorAll("iframe[src]")]
    .filter(isHidden).map((f) => abs(f.getAttribute("src"))).filter((u) => /^https?:/i.test(u)).slice(0, 10);
  const me = baseHost(location.hostname);
  let n = 0, ext = 0;
  for (const a of document.querySelectorAll("a[href]")) {
    const h = a.href;
    if (!/^https?:/i.test(h)) continue;
    n++;
    try { if (baseHost(new URL(h).hostname) !== me) ext++; } catch {}
    if (n >= 300) break;
  }
  info.n_links = n;
  info.ext_links_ratio = n ? Math.round((ext / n) * 100) / 100 : 0;
  return info;
}
