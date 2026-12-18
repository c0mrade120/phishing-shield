// Пункт 20 (версия 1.11): страница о приостановленном скачивании.
const q = new URLSearchParams(location.search);
const id = q.get("id");
let d = {};
try { d = JSON.parse(q.get("d") || "{}"); } catch {}
const $ = (x) => document.getElementById(x);
pgIconsIn();
const level = ["caution", "danger", "notice"].includes(d.level) ? d.level : "caution";
$("body").className = "lv-" + level;
$("title").textContent = level === "danger" ? "Опасное скачивание остановлено" : "Проверьте файл, прежде чем скачать";
$("name").textContent = d.name || "—";
$("kind").textContent = d.kind || "файл";
$("src").textContent = d.src || d.url || "—";
$("ref").textContent = d.ref || "неизвестно";
for (const line of d.reasons || []) {
  const li = document.createElement("li");
  li.innerHTML = pgIcon("triangle-alert", 16);
  const s = document.createElement("span");
  s.textContent = line.charAt(0).toUpperCase() + line.slice(1);
  li.append(s);
  $("why").append(li);
}
const act = (action) => async () => {
  const r = await chrome.runtime.sendMessage({ type: "download_action", id, action });
  $("msg").textContent = r && r.ok ? (action === "resume" ? "Скачивание продолжено." : "Скачивание отменено, недокачанный файл удалён.")
                                   : "Не получилось: " + ((r && r.error) || "скачивание уже завершено или отменено");
  $("cancel").disabled = $("resume").disabled = true;
};
$("cancel").onclick = act("cancel");
$("resume").onclick = act("resume");
