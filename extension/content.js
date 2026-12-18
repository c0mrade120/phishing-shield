// Контент-скрипт для обычных сайтов. Собирает признаки страницы (pageinfo.js) и отправляет их сервису:
//   * поля пароля и номера карты;
//   * куда отправляется форма с такими полями (чужой домен или mailto: — сильный признак);
//   * заголовок, название сайта, подписи логотипов и адрес иконки (поиск чужого бренда);
//   * скрытые iframe и доля ссылок на другие сайты (слабые признаки).
// Сам текст страницы и введённые данные никуда не отправляются.
// Плашку показываем для «внимание» и «осторожно»; при «опасно» фон открывает страницу-предупреждение.
var pgLastResult = null;              // последний ответ сервиса для этой страницы (читает guard.js)
(() => {
  if (window.top !== window) return; // только основная страница, не фреймы

  let shown = null;
  let lastKey = "";
  let retried = false;

  function check() {
    const page = pgPageInfo();
    // версия 1.10, пункт 9: устройство форм (что просят, куда уходит), без введённых значений
    try { const fi = pgFormInfo(); if (fi) page.forms = fi; } catch (e) {}
    // число ссылок на живых страницах меняется постоянно: в ключ его не включаем
    const key = location.href + "|" + JSON.stringify({ ...page, n_links: 0, ext_links_ratio: 0 });
    if (key === lastKey) return;
    lastKey = key;
    // версия 1.7: числовой отпечаток страницы для нейросети по содержимому (текст страницы не отправляется)
    try { page.pf = pgPageFeatures(page); } catch (e) {}
    chrome.runtime.sendMessage({ type: "check_page", url: location.href, page }, (r) => {
      if (chrome.runtime.lastError || !r) return;
      if (r.age_pending && !retried) {
        // сервис ещё узнаёт возраст домена: один раз переспросим через несколько секунд
        retried = true;
        setTimeout(() => { lastKey = ""; check(); }, 5000);
      }
      pgLastResult = r;                 // для карточки перед отправкой формы (guard.js)
      if (shown) { shown.remove(); shown = null; }
      const oa = r.oauth && (r.oauth.level === "notice" || r.oauth.level === "caution") ? r.oauth : null;
      if (oa) {
        // пункт 11: страница «Разрешить доступ» — какие права получит приложение
        const lvl = oa.level === "caution" || r.level === "caution" || r.level === "danger" ? "caution" : "notice";
        shown = pgBanner(lvl, `Проверьте, какой доступ вы даёте через ${oa.provider}`, oa.lines, { fixed: true });
        document.documentElement.appendChild(shown);
      } else if (r.level === "notice" || r.level === "caution" || r.level === "danger") {
        const title = r.level === "notice" && r.page_notice ? "Внимание: страница ведёт себя нечестно"
                    : r.level === "notice" ? "Внимание: это не официальный сайт"
                    : r.level === "caution" ? "Осторожно: сайт выглядит подозрительно"
                    : "Опасно: вероятно, фишинговый сайт";
        const lines = [r.why];
        if (r.explain && r.explain.summary) lines.push(r.explain.summary);
        shown = pgBanner(r.level, title, lines, { fixed: true });
        document.documentElement.appendChild(shown);
      }
    });
  }

  // пункт 18: ссылки страницы для отчёта — по одной на каждый чужой сайт, не больше 40 (только адреса)
  chrome.runtime.onMessage.addListener((m, _s, reply) => {
    if (!m || m.type !== "page_links") return;
    const base = (h) => (h || "").replace(/^www\./, "").split(".").slice(-2).join(".");
    const me = base(location.hostname);
    const seen = new Map();
    let total = 0, ext = 0;
    for (const a of document.querySelectorAll("a[href]")) {
      if (!/^https?:/i.test(a.href)) continue;
      total++;
      let h = "";
      try { h = base(new URL(a.href).hostname); } catch { continue; }
      if (h === me) continue;
      ext++;
      if (!seen.has(h) && seen.size < 40) seen.set(h, a.href.slice(0, 500));
    }
    reply({ total, ext, urls: [...seen.values()] });
  });

  check();
  // формы входа часто появляются позже (одностраничные сайты) — перепроверяем при изменениях
  let t = null;
  let last = Date.now();
  const later = () => {
    clearTimeout(t);
    // на «живых» страницах не чаще раза в 3 секунды: поиск поддельных элементов обходит страницу
    t = setTimeout(() => { last = Date.now(); check(); }, Math.max(1000, 3000 - (Date.now() - last)));
  };
  new MutationObserver(later).observe(document.documentElement, { childList: true, subtree: true });
  // inject.js отмечает подозрительные действия скриптов в атрибуте <html data-pg-beh>
  new MutationObserver(later).observe(document.documentElement, { attributes: true, attributeFilter: ["data-pg-beh", "data-pg-clipw", "data-pg-exfil", "data-pg-oauthpop"] });
})();
