// Пункты 10 и 12 плана (версия 1.10).
//  10. Повтор пароля: когда вы вводите пароль, фон расширения считает его отпечаток (PBKDF2 с солью) и
//      сравнивает с отпечатками паролей, которые вы отправляли на проверенные безопасные сайты.
//      Сам пароль нигде не хранится; на подозрительном сайте отпечаток не запоминается.
//  12. Карточка-итог перед отправкой формы: что вы отправляете, куда, риск и почему. Показывается, только если
//      есть повод: сайт «внимание» и выше, у формы нашлись опасные признаки или пароль от другого сайта.
//      Кнопки «Не отправлять» и «Отправить всё равно»; после подтверждения форма уходит как обычно.
(() => {
  if (window.top !== window) return;
  let enabled = true;
  chrome.storage.local.get({ enabled: true }, (s) => { enabled = s.enabled; });
  chrome.storage.onChanged.addListener((c) => { if (c.enabled) enabled = c.enabled.newValue; });

  const NAME = { safe: "безопасно", notice: "внимание", caution: "осторожно", danger: "опасно" };
  const reuse = new WeakMap();          // поле пароля -> {v: длина и хеш значения, others: [...]}
  let bypassUntil = 0;                  // после «Отправить всё равно» не мешаем 5 минут
  let open = null;

  const hostBase = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
  const sig = (v) => v.length + ":" + [...v].reduce((a, c) => (a * 31 + c.charCodeAt(0)) | 0, 7);   // только чтобы понять, менялось ли поле

  function askPw(el, record) {
    const v = el.value || "";
    if (v.length < 6) return Promise.resolve(null);
    const s = sig(v);
    const prev = reuse.get(el);
    if (prev && prev.v === s && !record) return Promise.resolve(prev);
    return new Promise((res) => {
      const lvl = typeof pgLastResult !== "undefined" && pgLastResult ? pgLastResult.level : "";
      chrome.runtime.sendMessage({ type: "pw_check", pw: v, url: location.href, record, level: lvl }, (r) => {
        if (chrome.runtime.lastError || !r) return res(null);
        const x = { v: s, others: r.others || [] };
        reuse.set(el, x);
        res(x);
      });
    });
  }
  // отпечаток считаем заранее (на 150 000 повторов уходит доля секунды), чтобы при отправке ответ был готов
  let tmr = null;
  document.addEventListener("input", (e) => {
    const el = e.target;
    if (!enabled || !el || el.type !== "password") return;
    clearTimeout(tmr);
    tmr = setTimeout(() => askPw(el, false), 500);
  }, true);

  function filled(scope) {
    const els = [...(scope || document).querySelectorAll("input, textarea")].filter((el) => el.value && el.type !== "hidden");
    const what = new Set();
    const attr = (el) => ((el.name || "") + " " + (el.id || "") + " " + (el.placeholder || "") + " " + (el.getAttribute("autocomplete") || "")).toLowerCase();
    const pws = [];
    for (const el of els) {
      const a = attr(el);
      if (el.type === "password") { pws.push(el); what.add(/pin|пин/.test(a) ? "ПИН-код" : "пароль"); }
      else if (/cc-number|card.?num|cardnumber|номер карты/.test(a) || /^\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4,7}$/.test(el.value.trim())) what.add("номер карты");
      else if (/cvv|cvc|csc|cc-csc/.test(a)) what.add("CVV-код");
      else if (/one-time-code|otp|sms|смс|код/.test(a)) what.add("код из СМС");
      else if (/passport|паспорт|снилс|snils/.test(a)) what.add("паспорт или СНИЛС");
      else if (/seed|mnemonic|фраз/.test(a)) what.add("секретную фразу");
    }
    return { what: [...what], pws };
  }

  function destOf(form) {
    let u = location.href, how = "этот же сайт";
    if (form) {
      const raw = (form.getAttribute("action") || "").trim();
      if (raw.toLowerCase().startsWith("mailto:")) return { text: "на почтовый ящик " + raw.slice(7).split("?")[0], bad: true };
      if (raw && raw !== "#" && !/^javascript:/i.test(raw)) { try { u = new URL(raw, location.href).href; } catch {} }
    }
    let h = "";
    try { h = new URL(u).hostname; } catch {}
    const other = hostBase(h) !== hostBase(location.hostname);
    if (other) how = "другой сайт";
    const secure = u.startsWith("https:");
    return { text: `${h.replace(/^www\./, "")} (${how}${secure ? ", соединение защищено" : ", БЕЗ шифрования"})`, bad: other || !secure };
  }

  function reasons(r, others) {
    const out = [];
    if (others && others.length)
      out.push(`Этот же пароль вы вводили на ${others.slice(0, 3).join(", ")}. Если этот сайт поддельный, ` +
               `пароль от ${others[0]} окажется у мошенников. Для каждого сайта лучше свой пароль.`);
    if (r && r.level !== "safe" && r.why) for (const p of String(r.why).split(". ").filter(Boolean).slice(0, 4)) out.push(p.replace(/\.$/, "") + ".");
    return out;
  }

  function shouldStop(r, info, others) {
    if (!enabled || Date.now() < bypassUntil || !info.what.length) return false;
    if (others && others.length && (!r || r.level !== "safe")) return true;
    if (!r) return false;
    if (r.level === "caution" || r.level === "danger") return true;
    if (r.level === "notice") return true;
    if (r.form && r.form.issues > 0) return true;
    return false;
  }

  // ---------------------------------------------------------------- карточка
  function card(r, info, dest, list, onSend) {
    pgEnsureFont();
    const level = r && (r.level === "caution" || r.level === "danger") ? r.level : "notice";
    const c = PG_LEVEL[level];
    const host = document.createElement("div");
    host.setAttribute("data-phish-guard", "submit-card");
    const root = host.attachShadow({ mode: "open" });
    root.innerHTML = `
      <style>
        ${pgBaseCss(c)}
        .dim { position: fixed; inset: 0; z-index: 2147483647; background: rgba(0,0,0,.55); display: grid; place-items: center; padding: 16px; }
        .card { width: min(460px, 100%); padding: 16px 16px 14px; animation: pgIn .18s cubic-bezier(.2,.8,.2,1); }
        @keyframes pgIn { from { opacity: 0; transform: translateY(-6px); } }
        .h { display: flex; gap: 12px; align-items: center; }
        .t { font-weight: 600; font-size: 15px; color: var(--c); }
        .st { font-size: 12px; color: var(--muted); margin-top: 1px; }
        dl { margin: 14px 0 0; display: grid; grid-template-columns: 104px 1fr; gap: 8px 10px; }
        dt { color: var(--muted); font-size: 12.5px; }
        dd { margin: 0; color: var(--ink); word-break: break-word; }
        dd.bad { color: var(--c); }
        ul { margin: 12px 0 0; padding: 10px 12px 10px 28px; border-radius: 8px; background: rgba(127,127,127,.09); color: var(--ink2); }
        li + li { margin-top: 5px; }
        .b { display: flex; gap: 8px; justify-content: flex-end; margin-top: 14px; flex-wrap: wrap; }
        button { all: unset; cursor: pointer; height: 32px; padding: 0 12px; border-radius: 8px; font: 600 13px/32px "PG Onest", "Segoe UI", system-ui, sans-serif;
                 border: 1px solid var(--line); color: var(--ink); }
        button:hover { background: rgba(127,127,127,.14); }
        button.main { background: var(--ink); color: #161716; border-color: var(--ink); }
        button.main:hover { background: #fff; }
        button:focus-visible { outline: 2px solid var(--c); outline-offset: 2px; }
        .s { display: flex; align-items: center; gap: 5px; margin-top: 12px; font-size: 11.5px; color: var(--muted); }
      </style>
      <div class="dim"><div class="card" role="alertdialog" aria-modal="true" aria-labelledby="pgT">
        <div class="h"><span class="ico">${pgIcon(c.icon, 17)}</span>
          <div><div class="t" id="pgT">Проверьте, прежде чем отправить</div><div class="st"></div></div></div>
        <dl>
          <dt>Вы отправляете</dt><dd class="what"></dd>
          <dt>Куда</dt><dd class="dest"></dd>
          <dt>Риск</dt><dd class="risk"></dd>
        </dl>
        <ul class="why"></ul>
        <div class="b"><button class="go">Отправить всё равно</button><button class="main stop">Не отправлять</button></div>
        <div class="s">${pgIcon("shield", 12)}Фишинг-щит · данные формы никуда не передаются</div>
      </div></div>`;
    const $ = (s) => root.querySelector(s);
    $(".st").textContent = location.hostname.replace(/^www\./, "");
    $(".what").textContent = info.what.join(", ");
    $(".dest").textContent = dest.text;
    $(".dest").classList.toggle("bad", !!dest.bad);
    const rk = r && typeof r.risk === "number" ? `${r.risk} из 100 · ${NAME[r.level] || r.level}` : "сайт ещё не проверен";
    $(".risk").textContent = rk;
    $(".risk").classList.toggle("bad", !!r && r.level !== "safe");
    const ul = $(".why");
    for (const l of list) { const li = document.createElement("li"); li.textContent = l; ul.append(li); }
    ul.hidden = !list.length;
    const close = () => { host.remove(); open = null; };
    $(".stop").addEventListener("click", close);
    $(".go").addEventListener("click", () => { close(); bypassUntil = Date.now() + 5 * 60 * 1000; onSend(); });
    root.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
    document.documentElement.appendChild(host);
    open = host;
    setTimeout(() => $(".stop").focus(), 0);
  }

  // ---------------------------------------------------------------- перехват отправки
  function intercept(e, form, resend) {
    if (open) { e.preventDefault(); e.stopImmediatePropagation(); return; }
    const info = filled(form || document);
    const r = typeof pgLastResult !== "undefined" ? pgLastResult : null;
    const pw = info.pws[0];
    const known = pw ? reuse.get(pw) : null;
    const others = known && known.v === sig(pw.value) ? known.others : null;
    if (!shouldStop(r, info, others)) {
      if (pw) askPw(pw, true);           // запомнить отпечаток (только если сайт проверен как безопасный)
      return;
    }
    e.preventDefault();
    e.stopImmediatePropagation();
    card(r, info, destOf(form), reasons(r, others), () => { if (pw) askPw(pw, false); resend(); });
  }

  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const submitter = e.submitter;
    intercept(e, form, () => { try { form.requestSubmit(submitter && submitter.form === form ? submitter : undefined); } catch { form.submit(); } });
  }, true);

  // одностраничные сайты отправляют данные скриптом по нажатию кнопки, без события submit
  document.addEventListener("click", (e) => {
    const b = e.target && e.target.closest && e.target.closest('button, input[type=submit], [role=button]');
    if (!b || Date.now() < bypassUntil) return;
    if (b.form && (b.type === "submit" || b.tagName === "INPUT")) return;          // обычная форма: дождёмся submit
    const SEL = 'input[type=password], input[autocomplete="cc-number"], input[name*="card" i]';
    let scope = b.form || b.parentElement;
    for (let i = 0; i < 6 && scope && !scope.querySelector(SEL); i++) scope = scope.parentElement;
    if (!scope || !scope.querySelector(SEL)) return;
    intercept(e, scope, () => b.click());
  }, true);
})();
