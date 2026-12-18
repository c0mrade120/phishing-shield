const KIND = { site: "сайт", email: "письмо", link: "ссылка" };
const LEVEL = { safe: "безопасно", notice: "внимание", spam: "спам", caution: "осторожно", danger: "опасно" };
const ACTION = { blocked: "заблокирован", allowed: "открыт вручную", marked: "ваша отметка", "": "предупреждение" };
const $ = (id) => document.getElementById(id);
let log = [];

function day(ts) {
  const d = new Date(ts);
  return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
}
const fmt = (ts) => new Date(ts).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });

function renderStats(stats) {
  const sum = { sites: 0, emails: 0, links: 0, warned: 0, blocked: 0 };
  for (let i = 0; i < 7; i++) {
    const s = stats[day(Date.now() - i * 864e5)] || {};
    for (const k in sum) sum[k] += s[k] || 0;
  }
  $("tSites").textContent = sum.sites.toLocaleString("ru-RU");
  $("tEmails").textContent = sum.emails.toLocaleString("ru-RU");
  $("tLinks").textContent = sum.links.toLocaleString("ru-RU");
  $("tWarned").textContent = sum.warned.toLocaleString("ru-RU");
  $("tBlocked").textContent = sum.blocked.toLocaleString("ru-RU");

  const days = [];
  for (let i = 13; i >= 0; i--) days.push(day(Date.now() - i * 864e5));
  const max = Math.max(1, ...days.map((d) => ((stats[d] || {}).warned || 0) + ((stats[d] || {}).blocked || 0)));
  const bars = $("bars");
  bars.textContent = "";
  for (const d of days) {
    const s = stats[d] || {};
    const el = document.createElement("div");
    el.className = "bar";
    el.title = `${d}: предупреждений ${s.warned || 0}, блокировок ${s.blocked || 0}, проверок сайтов ${s.sites || 0}`;
    for (const [cls, v] of [["w", s.warned || 0], ["b", s.blocked || 0]]) {
      const i = document.createElement("i");
      i.className = cls;
      i.style.height = (v / max) * 100 + "%";
      el.append(i);
    }
    const lab = document.createElement("span");
    lab.textContent = d.slice(8) + "." + d.slice(5, 7);
    el.append(lab);
    bars.append(el);
  }
}

function filtered() {
  const q = $("q").value.trim().toLowerCase();
  const k = $("fKind").value, l = $("fLevel").value;
  return log.filter((e) => (!k || e.kind === k) && (!l || e.level === l) &&
    (!q || [e.domain, e.url, e.subject, e.why, e.source].some((x) => (x || "").toLowerCase().includes(q))));
}

function renderRows() {
  const rows = $("rows");
  rows.textContent = "";
  const list = filtered();
  $("empty").hidden = list.length > 0;
  for (const e of list.slice(0, 300)) {
    const tr = document.createElement("tr");
    const td = (cls, text) => { const c = document.createElement("td"); c.className = cls; c.textContent = text; tr.append(c); return c; };
    td("time", fmt(e.t));
    td("", KIND[e.kind] || e.kind);
    const lv = td("", "");
    const p = document.createElement("span");
    p.className = "pill lv-" + e.level;
    p.innerHTML = pgIcon({ safe: "shield-check", danger: "shield-x", spam: "mail" }[e.level] || "shield-alert", 13);
    p.append(LEVEL[e.level] || e.level);
    lv.append(p);
    const what = td("what", e.kind === "email" ? e.subject : e.domain);
    const sm = document.createElement("small");
    sm.textContent = e.kind === "email" ? [e.domain, e.source].filter(Boolean).join(" · ") : (e.url || "");
    what.append(sm);
    td("", e.why || "");
    td("act", ACTION[e.action || ""] || e.action);
    rows.append(tr);
  }
  $("foot").textContent = `Показано ${Math.min(list.length, 300)} из ${list.length}. В журнале хранится до 1000 последних событий, ` +
    "счётчики за 90 дней. Безопасные сайты в журнал не записываются, считается только их число.";
}

function exportCsv() {
  const esc = (s) => '"' + String(s == null ? "" : s).replace(/"/g, '""') + '"';
  const head = ["время", "вид", "уровень", "домен_или_сервис", "адрес_или_тема", "причина", "источник", "действие"];
  const lines = [head.join(";")];
  for (const e of filtered()) {
    lines.push([new Date(e.t).toISOString(), KIND[e.kind] || e.kind, LEVEL[e.level] || e.level, e.domain,
                e.kind === "email" ? e.subject : e.url, e.why, e.source, ACTION[e.action || ""]].map(esc).join(";"));
  }
  const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "phishing-shield-journal-" + day(Date.now()) + ".csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

async function load() {
  const s = await chrome.storage.local.get({ journalLog: [], journalStats: {} });
  log = s.journalLog;
  renderStats(s.journalStats);
  renderRows();
}

pgIconsIn();
for (const id of ["q", "fKind", "fLevel"]) $(id).addEventListener("input", renderRows);
$("csv").onclick = exportCsv;
$("clear").onclick = async () => {
  if (!confirm("Удалить все записи журнала и счётчики?")) return;
  await chrome.storage.local.set({ journalLog: [], journalStats: {} });
  load();
};
chrome.storage.onChanged.addListener((ch) => { if (ch.journalLog || ch.journalStats) load(); });
load();
