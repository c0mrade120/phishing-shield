"""Самопроверка без запуска сервиса: модели грузятся и отвечают правильно.

Запуск:  python server/selftest.py   (его же вызывает install.ps1 после установки)
Код выхода 0 — всё в порядке.
"""
import sys
import time

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent))

ok = True


def show(name, good, detail):
    global ok
    ok &= good
    print(f"  [{'OK' if good else '!!'}] {name}: {detail}", flush=True)


print("Проверка модели сайтов (CNN+BiLSTM)...", flush=True)
from app import EmailModel, check_email, check_url  # noqa: E402

r = check_url({"url": "https://www.sberbank.ru/ru/person"})
show("sberbank.ru", r["level"] == "safe", r["level_text"])
r = check_url({"url": "http://paypal.com.secure-login-verify.xyz/webscr/update"})
show("поддельный paypal", r["level"] in ("caution", "danger"), r["level_text"])

print("Загрузка модели писем (XLM-RoBERTa, на процессоре до минуты)...", flush=True)
m = EmailModel()
t0 = time.time()
while not m.ready and not m.error and time.time() - t0 < 300:
    time.sleep(0.5)
if not m.ready:
    show("модель писем", False, m.error or "не загрузилась за 5 минут")
else:
    show("модель писем", True, f"готова, устройство: {m.device}")
    t1 = time.perf_counter()
    r = check_email({"subject": "Your account is suspended",
                     "body": "Dear customer, your account has been suspended. Verify your password "
                             "within 24 hours at http://secure-verify-login.xyz/account or it will be closed."}, m)
    ms = (time.perf_counter() - t1) * 1000
    show("фишинговое письмо", r["level"] in ("caution", "danger"), f"{r['level_text']} ({ms:.0f} мс)")
    r = check_email({"subject": "Meeting tomorrow",
                     "body": "Hi Tom, can we move our meeting to 3pm tomorrow? Thanks, Anna"}, m)
    show("обычное письмо", r["level"] == "safe", r["level_text"])

print("ИТОГ:", "всё работает" if ok else "есть ошибки, см. строки с !!", flush=True)
sys.exit(0 if ok else 1)
