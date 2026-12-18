// Пункт 17 плана (версия 1.12): своя нейросеть убирает рекламу.
// Адреса рамок, картинок, скриптов и рекламных ссылок страницы отправляются локальному сервису (только адреса);
// рамки и картинки, которые нейросеть считает рекламой, скрываются. Сайты, с которых нейросеть уже
// несколько раз видела рекламу, фон добавляет в правила блокировки браузера (declarativeNetRequest),
// и следующие загрузки с них не происходят вовсе.
(() => {
  if (window.top !== window) return;
  let on = true;
  const done = new WeakSet();
  const sent = new Set();
  let hidden = 0;

  function css() {
    if (document.getElementById("pg-ads-css")) return;
    const s = document.createElement("style");
    s.id = "pg-ads-css";
    s.textContent = "[data-pg-ad]{display:none!important}";
    (document.head || document.documentElement).appendChild(s);
  }

  // рекламный блок часто — ссылка с картинкой внутри: прячем ссылку целиком, если она не больше баннера
  const box = (el) => {
    const a = el.closest("a[href]");
    if (a && a.querySelectorAll("img, iframe").length <= 2 && (a.innerText || "").trim().length < 40) return a;
    return el;
  };

  function scan() {
    if (!on) return;
    const items = [], els = [];
    const add = (el, u, t) => {
      if (!u || !/^https?:/i.test(u) || done.has(el)) return;
      done.add(el);
      const key = t + "|" + u;
      if (sent.has(key) && t !== "image" && t !== "sub_frame") return;
      sent.add(key);
      items.push({ u: u.slice(0, 1500), t });
      els.push(el);
    };
    for (const f of document.querySelectorAll("iframe[src]")) add(f, f.src, "sub_frame");
    for (const i of document.querySelectorAll("img[src]")) {
      const r = i.getBoundingClientRect();
      if (r.width >= 30 && r.height >= 20 || !i.complete) add(i, i.currentSrc || i.src, "image");
    }
    for (const s of document.querySelectorAll("script[src]")) add(s, s.src, "script");
    if (!items.length) return;
    chrome.runtime.sendMessage({ type: "check_ads", page: location.href, items: items.slice(0, 200) }, (r) => {
      if (chrome.runtime.lastError || !r || !r.items) return;
      let n = 0;
      r.items.forEach((x, k) => {
        if (!x.ad || x.t === "script") return;          // скрипты не трогаем на странице: их блокирует браузер по правилам фона
        const el = els[k];
        if (!el || !el.isConnected) return;
        css();
        box(el).setAttribute("data-pg-ad", "1");
        n++;
      });
      hidden += n;
      if (n) chrome.runtime.sendMessage({ type: "ads_hidden", n });
    });
  }

  chrome.storage.local.get({ enabled: true, ads: true }, (s) => {
    on = s.enabled && s.ads;
    if (!on) return;
    scan();
    let t = null;
    new MutationObserver(() => { clearTimeout(t); t = setTimeout(scan, 1500); })
      .observe(document.documentElement, { childList: true, subtree: true });
  });
  chrome.storage.onChanged.addListener((c) => {
    if (c.ads && !c.ads.newValue) {
      on = false;
      document.querySelectorAll("[data-pg-ad]").forEach((e) => e.removeAttribute("data-pg-ad"));
    }
  });
})();
