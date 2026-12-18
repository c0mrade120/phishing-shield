// Общая часть проверки писем для Gmail и Mail.ru: когда открыто письмо, отправляет тему, текст,
// ссылки и сведения об отправителе в локальный сервис и вставляет плашку с результатом над текстом.
// cfg: { bodySel, isNested(el), subject(bodyEl), sender(bodyEl), senderName(bodyEl),
//        attachments(bodyEl) -> [имена файлов], headers(bodyEl) -> Promise<строка заголовков | "">, service }
function pgMailWatch(cfg) {
  const DONE = "data-pg-checked";
  const TITLES = {
    safe: "Письмо выглядит безопасным",
    spam: "Похоже на спам",
    notice: "Внимание: проверьте отправителя",
    caution: "Осторожно: письмо выглядит подозрительно",
    danger: "Опасно: вероятно, фишинговое письмо",
  };

  function withTimeout(p, ms) {
    return Promise.race([p, new Promise((res) => setTimeout(() => res(""), ms))]).catch(() => "");
  }

  async function collect(bodyEl) {
    const links = [...bodyEl.querySelectorAll("a[href]")].map((a) => ({
      href: a.href,
      text: (a.innerText || "").trim().slice(0, 200),
    }));
    const call = (f) => { try { return f ? f(bodyEl) : undefined; } catch (e) { return undefined; } };
    // исходные заголовки письма (SPF/DKIM/DMARC, Reply-To): с тем же входом в почту, без сторонних серверов
    const headers = cfg.headers ? await withTimeout(Promise.resolve(call(cfg.headers)), 4000) : "";
    return {
      subject: (cfg.subject(bodyEl) || "").trim().slice(0, 500),
      body: (bodyEl.innerText || "").slice(0, 20000),
      sender: call(cfg.sender) || "",
      sender_name: (call(cfg.senderName) || "").trim().slice(0, 200),
      attachments: (call(cfg.attachments) || []).slice(0, 30),
      headers: (headers || "").slice(0, 64000),
      links,
      service: cfg.service,
    };
  }

  async function checkBody(bodyEl) {
    if (bodyEl.hasAttribute(DONE)) return;
    if (!bodyEl.innerText || bodyEl.innerText.trim().length < 5) return;
    bodyEl.setAttribute(DONE, "1");
    const wait = pgBanner("offline", "Фишинг-щит проверяет письмо…", []);
    bodyEl.parentNode.insertBefore(wait, bodyEl);
    const email = await collect(bodyEl);
    chrome.runtime.sendMessage({ type: "check_email", email }, (r) => {
      wait.remove();
      if (chrome.runtime.lastError || !r) return;
      let banner;
      if (r.error) {
        banner = pgBanner("offline", "Письмо не проверено", ["Локальный сервис не запущен (run_server.bat)."]);
      } else {
        // 1.17: коротко — папка, ссылки, отправитель, риск; оценки модели и SPF/DKIM/DMARC — под «Подробнее»
        const lines = [], details = [];
        const cap = (s) => s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
        const why = (s) => (s || "").replace(/^нейросеть:\s*/i, "");
        if (r.mail_folder) {
          lines.push(r.mail_folder.folder
            ? `Папка: ${r.mail_folder.folder_text} — ${why(r.mail_folder.reason)}.`
            : `Папка: без метки — ${why(r.mail_folder.reason)}.`);
        }
        const bad = r.bad_links || [];
        lines.push(bad.length
          ? `Ссылки: проверено ${r.links_checked}, опасных ${bad.length}: ${bad.slice(0, 3).map((l) => l.url.replace(/^https?:\/\//, "").slice(0, 50)).join(", ")}.`
          : `Ссылки: проверено ${r.links_checked}, опасных нет.`);
        if (r.sender && r.sender.from) {
          const warn = (r.sender.signals || []).some((s) => s.strength === "strong" || s.strength === "medium");
          lines.push(!r.sender.verified ? `Отправитель не подтверждён (${r.sender.from}).`
            : warn ? `Адрес отправителя настоящий (${r.sender.from}), но письмо выдаёт себя за другого.`
            : `Отправитель подтверждён (${r.sender.from}).`);
          details.push(`Подлинность отправителя: ${r.sender.auth_summary}.`);
        }
        // причины тревоги (подделка отправителя, опасные вложения и т. п.) — видны сразу; «признаков не найдено» — нет
        for (const x of r.reasons || []) {
          if (/признаков фишинга и спама не найдено|^ссылка https?:/.test(x)) continue;
          if (lines.some((l) => l.toLowerCase().includes(x.toLowerCase().slice(0, 60)))) continue;   // уже сказано в строке «Папка»
          if (r.level !== "safe") lines.push(cap(x));
        }
        if (typeof r.risk === "number") lines.push(`Риск: ${r.risk} из 100.`);
        if (r.probs) {
          const pc = (x) => Math.round(x * 100) + "%";
          details.push(`Нейросеть по тексту: обычное ${pc(r.probs.ham)}, спам ${pc(r.probs.spam)}, фишинг ${pc(r.probs.phishing)}.`);
        } else if (!r.model_ready) {
          details.push("Модель писем ещё загружается, проверены только ссылки и отправитель.");
        }
        if (r.verdict_explain) details.push(r.verdict_explain);
        banner = pgBanner(r.level, TITLES[r.level] || r.level_text, lines, { details });
      }
      bodyEl.parentNode.insertBefore(banner, bodyEl);
    });
  }

  function scan() {
    document.querySelectorAll(cfg.bodySel).forEach((el) => {
      if (cfg.isNested(el)) return;     // цитаты и вложенные блоки
      checkBody(el);
    });
  }

  let t = null;
  new MutationObserver(() => {
    clearTimeout(t);
    t = setTimeout(scan, 600);
  }).observe(document.body, { childList: true, subtree: true });
  scan();
}

// Заголовки из текста исходного письма: всё до первой пустой строки
function pgHeadersOf(raw) {
  raw = (raw || "").replace(/\r\n/g, "\n");
  const cut = raw.indexOf("\n\n");
  const h = cut > 0 ? raw.slice(0, cut + 1) : "";
  return /^(received|from|return-path|delivered-to|authentication-results|arc-|x-)[\w-]*:/im.test(h) &&
         /^from:/im.test(h) ? h : "";
}
