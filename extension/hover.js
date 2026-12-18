// Подсказка при наведении на ссылку: показывает, куда ссылка ведёт на самом деле
// (без обёрток почты и соцсетей, с раскрытием сокращателей) и вердикт для этого адреса.
// На ссылку при этом никто не переходит: адрес проверяет локальный сервис.
// Ссылки внутри того же сайта пропускаем, чтобы подсказка не мешала.
(() => {
  if (window.top !== window) return;
  const DELAY = 450;                       // мс: курсор должен задержаться на ссылке
  const TITLE = { safe: "Безопасно", notice: "Внимание", caution: "Осторожно", danger: "Опасно",
                  wait: "Проверяю ссылку…", off: "Не проверено" };
  const LVL = { wait: "offline", off: "offline" };
  const cache = new Map();
  let enabled = true;
  chrome.storage.local.get({ enabled: true, hover: true }, (s) => { enabled = s.enabled && s.hover; });
  chrome.storage.onChanged.addListener(() =>
    chrome.storage.local.get({ enabled: true, hover: true }, (s) => { enabled = s.enabled && s.hover; if (!enabled) hide(); }));

  const baseHost = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
  const isMail = /(^|\.)mail\.google\.com$|(^|\.)mail\.ru$|(^|\.)mail\.yandex\./.test(location.hostname);

  let host = null, box = null, timer = null, current = null;

  function ensure() {
    if (host) return;
    host = document.createElement("div");
    host.setAttribute("data-phish-guard", "hover");
    pgEnsureFont();
    root = host.attachShadow({ mode: "open" });
    document.documentElement.appendChild(host);
  }

  let root = null;
  function paint(level) {
    const c = PG_LEVEL[LVL[level] || level] || PG_LEVEL.offline;
    root.innerHTML = `
      <style>
        ${pgBaseCss(c)}
        .card { position: fixed; z-index: 2147483647; width: max-content; max-width: min(400px, calc(100vw - 16px));
                padding: 10px 12px; pointer-events: none; display: none; font-size: 12.5px; }
        .h { display: flex; align-items: center; gap: 9px; }
        .ico { width: 24px; height: 24px; border-radius: 6px; }
        .t { font-weight: 600; color: var(--c); font-size: 13px; }
        .u { display: block; margin-top: 7px; padding: 6px 8px; border-radius: 6px; background: rgba(127,127,127,.09);
             font: 400 12px/1.45 "PG Onest", "Segoe UI", system-ui, sans-serif; color: var(--ink); word-break: break-all; }
        .w { display: block; margin-top: 6px; color: var(--ink2); }
        .n { display: flex; align-items: center; gap: 5px; margin-top: 6px; font-size: 11px; color: var(--muted); }
        .w:empty { display: none; }
      </style>
      <div class="card"><span class="h"><span class="ico">${pgIcon(c.icon, 14)}</span><span class="t"></span></span>
        <span class="u"></span><span class="w"></span><span class="n">${pgIcon("shield", 11)}<span class="nt"></span></span></div>`;
    box = root.querySelector(".card");
  }

  function hide() {
    clearTimeout(timer);
    current = null;
    if (box) box.style.display = "none";
  }

  function place(a) {
    const r = a.getBoundingClientRect();
    box.style.display = "block";
    const bw = box.offsetWidth, bh = box.offsetHeight;
    let x = Math.min(Math.max(8, r.left), innerWidth - bw - 8);
    let y = r.bottom + 8;
    if (y + bh > innerHeight - 8) y = Math.max(8, r.top - bh - 8);
    box.style.left = x + "px";
    box.style.top = y + "px";
  }

  function show(a, level, url, why, note) {
    ensure();
    paint(level);
    box.querySelector(".t").textContent = TITLE[level] || TITLE.off;
    box.querySelector(".u").textContent = url.length > 160 ? url.slice(0, 160) + "…" : url;
    box.querySelector(".w").textContent = why ? why.charAt(0).toUpperCase() + why.slice(1) : "";
    box.querySelector(".nt").textContent = note || "Фишинг-щит";
    place(a);
  }

  function render(a, r) {
    if (current !== a) return;
    if (!r || r.error) return show(a, "off", a.href, "Локальный сервис не запущен (run_server.bat)");
    const note = r.hops ? (r.shortener ? "Сокращённая ссылка раскрыта" : "Ссылка-обёртка снята")
                          + ` · переходов: ${r.hops}` : "Настоящий адрес ссылки · Фишинг-щит";
    show(a, r.level, r.final, r.why, note);
  }

  document.addEventListener("mouseover", (e) => {
    if (!enabled) return;
    const a = e.target.closest && e.target.closest("a[href]");
    if (!a || a === current) return;
    hide();
    const href = a.href;
    if (!/^https?:\/\//i.test(href)) return;
    let h = "";
    try { h = new URL(href).hostname; } catch { return; }
    if (!isMail && baseHost(h) === baseHost(location.hostname)) return;   // ссылка внутри того же сайта
    current = a;
    timer = setTimeout(() => {
      if (current !== a) return;
      if (cache.has(href)) return render(a, cache.get(href));
      show(a, "wait", href, "");
      const text = (a.innerText || "").trim().slice(0, 200);
      chrome.runtime.sendMessage({ type: "check_link", href, text }, (r) => {
        if (chrome.runtime.lastError) return;
        if (r && !r.error) cache.set(href, r);
        render(a, r);
      });
    }, DELAY);
  }, true);

  document.addEventListener("mouseout", (e) => {
    const a = e.target.closest && e.target.closest("a[href]");
    if (a && a === current && !(e.relatedTarget && a.contains(e.relatedTarget))) hide();
  }, true);
  addEventListener("scroll", hide, true);
  addEventListener("blur", hide);
})();
