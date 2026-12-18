// Gmail, мир страницы (world MAIN). Единственная задача: передать контент-скрипту gmail.js служебный
// ключ ящика «ik» (GLOBALS[9]), без которого нельзя открыть «Показать оригинал» — исходные заголовки
// письма (SPF/DKIM/DMARC, Reply-To). Ничего не отправляет и не читает, кроме этого ключа.
(function () {
  let tries = 0;
  function put() {
    try {
      const g = window.GLOBALS;
      const ik = g && typeof g[9] === "string" && /^[0-9a-f]{6,16}$/i.test(g[9]) ? g[9] : "";
      if (ik) return document.documentElement.setAttribute("data-pg-ik", ik);
    } catch (e) { /* нет доступа — gmail.js поищет ключ сам */ }
    if (++tries < 20) setTimeout(put, 1000);
  }
  put();
})();
