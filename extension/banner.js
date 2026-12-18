// Общая плашка-предупреждение для сайтов и почты. Рисуется в Shadow DOM, чтобы стили сайта её не ломали.
// Одна тёмная тема, один шрифт. Шрифт Onest подключается из файлов расширения под отдельным именем «PG Onest», чтобы не мешать сайту.
const PG_LEVEL = {
  safe:    { icon: "shield-check",   c: "#1e7a52", soft: "#e2f1e8", dc: "#63c58f", dsoft: "#1c3226" },
  notice:  { icon: "shield-alert",   c: "#a86b00", soft: "#f8edd5", dc: "#e2b04f", dsoft: "#362c17" },
  spam:    { icon: "mail",           c: "#a86b00", soft: "#f8edd5", dc: "#e2b04f", dsoft: "#362c17" },
  caution: { icon: "shield-alert",   c: "#c2510f", soft: "#fbe6d8", dc: "#f08a4b", dsoft: "#3a2518" },
  danger:  { icon: "shield-x",       c: "#c1253d", soft: "#f9e1e4", dc: "#f06b7d", dsoft: "#3b1d22" },
  offline: { icon: "shield-question", c: "#7a7c82", soft: "#ecebe7", dc: "#8f8e88", dsoft: "#2a2b29" },
};

function pgEnsureFont() {
  if (document.getElementById("pg-font")) return;
  const u = (f) => chrome.runtime.getURL("assets/fonts/" + f);
  const face = (w) =>
    `@font-face{font-family:"PG Onest";font-weight:${w};font-display:swap;src:url(${u(`onest-cyrillic-${w}-normal.woff2`)}) format("woff2");unicode-range:U+0400-045F,U+0490-0491,U+04B0-04B1,U+2116}` +
    `@font-face{font-family:"PG Onest";font-weight:${w};font-display:swap;src:url(${u(`onest-latin-${w}-normal.woff2`)}) format("woff2");unicode-range:U+0000-00FF,U+2000-206F,U+20AC,U+2122,U+2212}`;
  const st = document.createElement("style");
  st.id = "pg-font";
  st.textContent = face(400) + face(600);
  (document.head || document.documentElement).appendChild(st);
}

// общие стили для плашки и подсказки по ссылке
function pgBaseCss(c) {
  return `
    :host { all: initial; }
    .card { --c: ${c.dc}; --soft: ${c.dsoft}; --bg: #1e1f1e; --ink: #ecebe6; --ink2: #c3c2bc; --muted: #8f8e88; --line: #343532;
            font: 400 13.5px/1.45 "PG Onest", "Segoe UI", system-ui, sans-serif; color: var(--ink); background: var(--bg);
            border: 1px solid var(--line); border-radius: 12px; box-sizing: border-box;
            box-shadow: 0 10px 30px -8px rgba(0,0,0,.55), 0 2px 6px rgba(0,0,0,.25); -webkit-font-smoothing: antialiased; }
    .ico { flex: none; width: 30px; height: 30px; border-radius: 8px; display: grid; place-items: center; background: var(--soft); color: var(--c); }
    .ico svg { display: block; }`;
}

// level: уровень; title: заголовок; lines: массив строк пояснения; opts.fixed — прибить к верху окна
function pgBanner(level, title, lines, opts = {}) {
  pgEnsureFont();
  const c = PG_LEVEL[level] || PG_LEVEL.offline;
  const host = document.createElement("div");
  host.setAttribute("data-phish-guard", "banner");
  const root = host.attachShadow({ mode: "open" });
  root.innerHTML = `
    <style>
      ${pgBaseCss(c)}
      .card { display: flex; gap: 12px; align-items: flex-start; padding: 12px 12px 12px 14px; margin: 8px 0; width: 100%; }
      .fixed { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); z-index: 2147483647;
               width: min(560px, calc(100vw - 24px)); margin: 0; animation: pgIn .22s cubic-bezier(.2,.8,.2,1); }
      @keyframes pgIn { from { opacity: 0; transform: translate(-50%, -6px); } }
      .txt { flex: 1; min-width: 0; padding-top: 1px; }
      .t { display: block; font-weight: 600; color: var(--c); font-size: 14px; letter-spacing: -.005em; }
      .l { display: block; margin-top: 3px; color: var(--ink2); word-break: break-word; }
      .s { display: flex; align-items: center; gap: 5px; margin-top: 7px; font-size: 11.5px; color: var(--muted); }
      .x { all: unset; flex: none; cursor: pointer; width: 26px; height: 26px; border-radius: 6px; display: grid; place-items: center; color: var(--muted); }
      .x:hover { background: rgba(127,127,127,.14); color: var(--ink); }
      .x:focus-visible { outline: 2px solid var(--c); }
    </style>
    <div class="card ${opts.fixed ? "fixed" : ""}" role="alert">
      <span class="ico">${pgIcon(c.icon, 17)}</span>
      <span class="txt">
        <span class="t"></span>
        <span class="lines"></span>
        <span class="s">${pgIcon("shield", 12)}Фишинг-щит · проверка на вашем компьютере</span>
      </span>
      <button class="x" title="Скрыть" aria-label="Скрыть">${pgIcon("x", 16)}</button>
    </div>`;
  root.querySelector(".t").textContent = title;
  const box = root.querySelector(".lines");
  for (const l of lines) {
    const s = document.createElement("span");
    s.className = "l";
    s.textContent = l;
    box.append(s);
  }
  // 1.17: opts.details — строки под ссылкой «Подробнее» (свёрнуто; для писем: оценки модели, SPF/DKIM/DMARC)
  if (opts.details && opts.details.length) {
    const st = document.createElement("style");
    st.textContent = `.more { all: unset; display: inline-block; margin-top: 5px; color: var(--muted); font-size: 12px; cursor: pointer;
                              text-decoration: underline; text-underline-offset: 2px; }
                      .more:hover { color: var(--ink); } .more:focus-visible { outline: 2px solid var(--c); }
                      .det .l { font-size: 12.5px; color: var(--muted); }`;
    root.append(st);
    const btn = document.createElement("button");
    btn.className = "more";
    btn.textContent = "Подробнее";
    const det = document.createElement("span");
    det.className = "det";
    det.hidden = true;
    for (const l of opts.details) {
      const s = document.createElement("span");
      s.className = "l";
      s.textContent = l;
      det.append(s);
    }
    btn.addEventListener("click", () => { det.hidden = !det.hidden; btn.textContent = det.hidden ? "Подробнее" : "Скрыть подробности"; });
    box.append(btn, det);
  }
  root.querySelector(".x").addEventListener("click", () => host.remove());
  return host;
}
