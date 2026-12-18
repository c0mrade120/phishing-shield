// Пункт 19 (версия 1.11): анализатор ссылки без открытия.
const NAME = { safe: "Безопасно", notice: "Внимание", caution: "Осторожно", danger: "Опасно" };
const ICON = { safe: "shield-check", notice: "shield-alert", caution: "shield-alert", danger: "shield-x" };
const $ = (x) => document.getElementById(x);
pgIconsIn();

function lvClass(el, lv) {
  el.classList.remove("lv-safe", "lv-notice", "lv-caution", "lv-danger", "lv-off");
  el.classList.add(NAME[lv] ? "lv-" + lv : "lv-off");
}
const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : "");

async function run(href) {
  href = href.trim();
  if (!href) return;
  $("err").hidden = true;
  $("go").disabled = true;
  $("go").classList.add("busy");
  $("foot").textContent = "Прохожу по цепочке…";
  let r;
  try { r = await chrome.runtime.sendMessage({ type: "analyze_link", href }); } finally {
    $("go").disabled = false; $("go").classList.remove("busy");
  }
  if (!r || r.error && !r.steps) {
    $("err").hidden = false;
    $("err").textContent = (r && r.error) || "Сервис не запущен (run_server.bat)";
    $("foot").textContent = "";
    return;
  }
  const box = $("res");
  box.hidden = false;
  lvClass(box, r.level);
  $("vi").innerHTML = pgIcon(ICON[r.level] || "shield-question", 21);
  $("vl").textContent = (NAME[r.level] || r.level) + (typeof r.risk === "number" ? ` · риск ${r.risk} из 100` : "");
  $("vd").textContent = r.final_domain || "";
  $("vw").textContent = cap(r.why);
  $("fin").textContent = r.final;
  $("kind").textContent = r.kind ? cap(r.kind_text) + (r.kind.name ? ` (${r.kind.name})` : "") : "не удалось узнать" + (r.error ? `: ${r.error}` : "");
  $("hops").textContent = r.hops ? String(r.hops) : "нет, ссылка ведёт сразу на этот адрес";
  $("notes").textContent = "";
  for (const n of r.notes || []) { const li = document.createElement("li"); li.textContent = cap(n); $("notes").append(li); }
  $("stepsBox").hidden = false;
  const ol = $("steps");
  ol.textContent = "";
  for (const s of r.steps) {
    const li = document.createElement("li");
    li.className = "lv-" + (NAME[s.level] ? s.level : "off");
    const main = document.createElement("div");
    const u = document.createElement("div"); u.className = "u"; u.textContent = s.url;
    const how = document.createElement("div"); how.className = "how"; how.textContent = cap(s.how) + (s.status ? ` · ответ ${s.status}` : "") + (s.note ? ` · ${s.note}` : "");
    const why = document.createElement("div"); why.className = "sw2"; why.textContent = cap(s.why);
    main.append(u, how, why);
    const pill = document.createElement("span"); pill.className = "pill"; pill.innerHTML = pgIcon(ICON[s.level] || "shield", 13);
    pill.append(NAME[s.level] || s.level);
    li.append(main, pill);
    ol.append(li);
  }
  $("foot").textContent = `Проверено за ${(r.ms / 1000).toFixed(1).replace(".", ",")} с. Вердикт по каждому шагу — по адресу (нейросеть, списки, правила); страницы в браузере не открывались.`;
}

$("f").onsubmit = (e) => { e.preventDefault(); run($("u").value); };
const u0 = new URLSearchParams(location.search).get("u");
if (u0) { $("u").value = u0; run(u0); }
