const q = new URLSearchParams(location.search);
const url = q.get("u") || "";
const src = q.get("src") || "model";
const p = Math.round(parseFloat(q.get("p") || "0") * 1000) / 10;

pgIconsIn();
document.getElementById("url").textContent = url;
const ul = document.getElementById("why");
for (const line of (q.get("why") || "модель считает адрес фишинговым").split(". ")) {
  if (!line.trim()) continue;
  const li = document.createElement("li");
  li.innerHTML = pgIcon("triangle-alert", 16);
  const s = document.createElement("span");
  const t = line.trim().replace(/\.$/, "");
  s.textContent = t.charAt(0).toUpperCase() + t.slice(1);
  li.append(s);
  ul.append(li);
}
document.getElementById("src").textContent = {
  list: "найден в списке известного фишинга",
  page: "подозрительное содержимое страницы",
  user: "ваша отметка «это фишинг»",
  model: "нейросеть по адресу",
}[src] || "нейросеть по адресу";
document.getElementById("foot").textContent = src === "list"
  ? "Адрес есть в открытых списках OpenPhish или PhishTank, которые вы скачали кнопкой «Обновить списки»."
  : `Решение принято на вашем компьютере, вероятность фишинга по адресу ${String(p).replace(".", ",")} %. Модель может ошибаться.`;

// версия 1.12.2: все проверки сервиса и сводка «почему такой уровень»
(() => {
  let ch = [];
  try { ch = JSON.parse(q.get("ch") || "[]"); } catch {}
  const ve = q.get("ve") || "";
  if (!ch.length && !ve) return;
  const $ = (id) => document.getElementById(id);
  $("chSec").hidden = false;
  $("ve").textContent = ve;
  $("ve").hidden = !ve;
  const ICON = { ok: "circle-check", warn: "circle-alert", bad: "circle-x", skip: "circle-minus" };
  for (const c of ch) {
    const li = document.createElement("li");
    li.className = c.s || "skip";
    li.innerHTML = pgIcon(ICON[c.s] || "circle-minus", 16);
    const d = document.createElement("div");
    const b = document.createElement("b"); b.textContent = c.t;
    const t = document.createElement("span"); t.className = "t";
    t.textContent = c.x ? c.x.charAt(0).toUpperCase() + c.x.slice(1) : "";
    d.append(b, t); li.append(d);
    $("checks").append(li);
  }
})();
if (q.get("risk")) document.getElementById("foot").textContent += ` Риск ${q.get("risk")} из 100.`;
if (q.get("nn") === "1") document.getElementById("foot").textContent +=
  " Включён режим «Только нейросеть»: белый список и списки фишинга не используются, поэтому ложных блокировок больше.";

// подробное объяснение модели адресов (common/explain.py)
(() => {
  let ex = null;
  try { ex = JSON.parse(q.get("ex") || "null"); } catch {}
  if (!ex || !ex.parts || !ex.parts.length) return;
  const $ = (id) => document.getElementById(id);
  $("exSec").hidden = false;
  $("exSum").textContent = ex.s;
  const maxE = Math.max(...ex.parts.map((p) => p.e), 1);
  // адрес с подсвеченными частями: чем сильнее часть повлияла, тем ярче
  const box = $("exUrl");
  let rest = url.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  const marks = ex.parts.map((p) => ({ t: p.t.replace(/^\./, ""), a: 0.15 + 0.55 * (p.e / maxE) }));
  const low = rest.toLowerCase();
  const spans = [];
  for (const m of marks) {
    const i = low.indexOf(m.t.toLowerCase());
    if (i >= 0 && !spans.some((s) => i < s.i + s.n && s.i < i + m.t.length)) spans.push({ i, n: m.t.length, a: m.a });
  }
  spans.sort((a, b) => a.i - b.i);
  let pos = 0;
  for (const s of spans) {
    box.append(document.createTextNode(rest.slice(pos, s.i)));
    const mk = document.createElement("mark");
    mk.style.setProperty("--a", s.a.toFixed(2));
    mk.textContent = rest.slice(s.i, s.i + s.n);
    box.append(mk);
    pos = s.i + s.n;
  }
  box.append(document.createTextNode(rest.slice(pos)));
  const pct = (p) => (p >= 0.999 ? "более 99,9" : (p * 100).toFixed(1).replace(".", ",")) + " %";
  for (const p of ex.parts) {
    const d = document.createElement("div");
    d.className = "part";
    const top = document.createElement("div");
    top.className = "ptop";
    const c = document.createElement("code"); c.textContent = p.t;
    const k = document.createElement("span"); k.className = "k"; k.textContent = p.k;
    const pw = document.createElement("span"); pw.className = "pw"; pw.textContent = "без этой части: " + pct(p.pw);
    top.append(c, k, pw);
    const meter = document.createElement("div"); meter.className = "meter";
    const bar = document.createElement("i"); bar.style.width = Math.round(100 * p.e / maxE) + "%";
    meter.append(bar);
    d.append(top, meter);
    if (p.h && p.h.length) {
      const ul = document.createElement("ul");
      for (const h of p.h) { const li = document.createElement("li"); li.textContent = h; ul.append(li); }
      d.append(ul);
    }
    $("exParts").append(d);
  }
})();

document.getElementById("back").onclick = () => {
  // шаг назад делает фоновый скрипт: если там снова опасный сайт, он шагнёт дальше
  chrome.runtime.sendMessage({ type: "leave", url });
};

document.getElementById("trust").onclick = () => {
  if (!/^https?:\/\//i.test(url)) return;
  chrome.runtime.sendMessage({ type: "feedback", url, label: src === "user" ? "reset" : "safe", level: "danger", p: parseFloat(q.get("p") || "0"), open: true });
};
if (src === "user") document.getElementById("trustText").textContent = "Убрать отметку и открыть";

document.getElementById("go").onclick = () => {
  if (/^https?:\/\//i.test(url)) chrome.runtime.sendMessage({ type: "allow_and_go", url });
};
