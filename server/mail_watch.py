"""Почтовый сторож (версия 1.14): раскладывает новые письма Gmail по 4 меткам.

Как работает
  * раз в 5 минут заходит в ящик по IMAP (imap.gmail.com, пароль приложения Google), берёт новые письма
    из «Входящих» (только заголовки и текст, письмо остаётся непрочитанным: BODY.PEEK);
  * нейросеть (models/mail4_xlmr/final) + правила (common/mail_rules.decide) → папка, уверенность, причина;
  * ставит метку X-GM-LABELS «Люди» / «Важное» / «Рассылки» / «Фишинг».
    Режимы: off — выключен; labels — только метки (по умолчанию); move — метки и перенос: у «Рассылок»
    и «Фишинга» снимается метка «Входящие» (письмо остаётся в «Вся почта», ничего не удаляется);
  * не уверен — метки нет, письмо остаётся во «Входящих»;
  * коррекция: если вы сами переставили метку (например, «Рассылки» → «Люди»), сторож замечает это
    при следующем проходе, создаёт правило для отправителя и записывает отметку для дообучения;
  * очистка «Рассылок» (по умолчанию выключена): раз в сутки в Корзину — письма с меткой «Рассылки»
    старше 30 дней, только непрочитанные, без звёздочки, не из правил «не трогать». «Фишинг» не трогается.

Безопасность и личные данные
  * пароль приложения хранится в диспетчере учётных данных Windows (keyring), не в файлах и не в логах;
  * журнал data/user/mail_log.jsonl — без текстов: адрес отправителя, хеш темы, папка, причина;
  * письма никуда, кроме этого компьютера, не уходят.
Mail.ru (imap.mail.ru) заложен в коде, но в окне не включается: не проверен на настоящем ящике.
"""
import base64
import csv
import imaplib
import json
import re
import ssl
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from common import mail_rules as MR
from common.paths import ROOT

import os

# Только для проверок и снимков экрана (scripts/72): поддельный IMAP на 127.0.0.1 и отдельная папка данных.
# В обычной работе переменные не заданы.
TEST_IMAP = os.environ.get("PG_MAIL_TEST_IMAP", "")          # "127.0.0.1:порт"
USER = Path(os.environ.get("PG_USER_DIR") or ROOT / "data" / "user")
SETTINGS = USER / "mail_settings.json"
LOG = USER / "mail_log.jsonl"
CORR = USER / "mail_corrections.csv"
CONTACTS = USER / "mail_contacts.json"
STATE = USER / "mail_state.json"
ACTIVE_FILE = ROOT / "models" / "mail4_active.json"     # 1.18: модель после дообучения на решениях (кнопка «Поставить»)
try:
    _active = json.loads(ACTIVE_FILE.read_text(encoding="utf-8"))["dir"]
except (OSError, ValueError, KeyError):
    _active = None
MODEL_DIR = Path(os.environ.get("PG_MAIL_MODEL") or _active or ROOT / "models" / "mail4_xlmr" / "final")
KEYRING_SERVICE = "PhishGuard-mail"
_test_vault = {}

PROVIDERS = {
    "gmail": {"host": "imap.gmail.com", "port": 993, "ssl": True, "labels": True, "enabled": True},
    "mailru": {"host": "imap.mail.ru", "port": 993, "ssl": True, "labels": False, "enabled": False},
}
DEFAULTS = {"provider": "gmail", "address": "", "mode": "labels", "cleanup": False, "cleanup_days": 30,
            "phishing_keep_days": 90, "interval_min": 5, "first_days": 2, "connected": False}
MODES = ("off", "labels", "move")


# ------------------------------------------------------------------ имена меток (IMAP modified UTF-7)
def imap_utf7(s: str) -> str:
    out, buf = [], []

    def flush():
        if buf:
            b = base64.b64encode("".join(buf).encode("utf-16-be")).decode().rstrip("=").replace("/", ",")
            out.append("&" + b + "-")
            buf.clear()
    for ch in s:
        if 0x20 <= ord(ch) <= 0x7e:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def imap_utf7_decode(s: str) -> str:
    def dec(m):
        b = m.group(1)
        if not b:
            return "&"
        b = b.replace(",", "/")
        return base64.b64decode(b + "=" * (-len(b) % 4)).decode("utf-16-be")
    return re.sub(r"&([A-Za-z0-9+,]*)-", dec, s)


def label_arg(name: str) -> str:
    return '"' + imap_utf7(name).replace("\\", "\\\\").replace('"', '\\"') + '"'


# ------------------------------------------------------------------ пароль
def _kr():
    import keyring
    return keyring


def set_password(address: str, password: str):
    if TEST_IMAP:
        _test_vault[address] = password
        return
    _kr().set_password(KEYRING_SERVICE, address, password)


def get_password(address: str):
    if TEST_IMAP:
        return _test_vault.get(address)
    try:
        return _kr().get_password(KEYRING_SERVICE, address)
    except Exception:
        return None


# ------------------------------------------------------------------ вход через Google OAuth (1.16.1)
# Файл клиента «Компьютерное приложение» из Google Cloud Console кладёт пользователь: private/google_client.json.
# Refresh-токен хранится в диспетчере учётных данных Windows (keyring, служба PhishGuard-mail-oauth), не в файлах.
CLIENT_FILE = ROOT / "private" / "google_client.json"
OAUTH_SCOPES = ["https://mail.google.com/", "openid", "https://www.googleapis.com/auth/userinfo.email"]
OAUTH_SERVICE = "PhishGuard-mail-oauth"
OAUTH_WEB_PORT = 8790
FETCH_BYTES = 512 * 1024     # 1.17.1: сколько байт письма читать (без больших вложений)
BACKFILL_MAX = 5000         # «Разобрать всю почту»: не больше стольких последних писем за один запуск
# метки в Gmail: «Важное» и «Важно» заняты системной меткой (в русском Gmail «[Gmail]/Важное» = \\Important, STORE отвергается:
# «Label name is not allowed», проверено на ящике 20.11), поэтому в ящике — «Важные письма»; в окне расширения папка «Важное»
GMAIL_LABEL = {"people": "Люди", "important": "Важные письма", "newsletters": "Рассылки", "phishing": "Фишинг"}
UNSURE_LABEL = "Проверить"   # 1.18: письма «не уверен» — чтобы видеть их в Gmail и разложить вручную
OAUTH_EXPIRED = "Вход в Google истёк или отозван — нажмите «Войти через Google» снова"


def oauth_save(address: str, data: dict):
    if TEST_IMAP:
        _test_vault["oauth:" + address] = json.dumps(data)
        return
    _kr().set_password(OAUTH_SERVICE, address, json.dumps(data))


def oauth_load(address: str):
    try:
        raw = _test_vault.get("oauth:" + address) if TEST_IMAP else _kr().get_password(OAUTH_SERVICE, address)
        return json.loads(raw) if raw else None
    except Exception:  # noqa: BLE001
        return None


def oauth_delete(address: str):
    if TEST_IMAP:
        _test_vault.pop("oauth:" + address, None)
        return
    try:
        _kr().delete_password(OAUTH_SERVICE, address)
    except Exception:  # noqa: BLE001
        pass


def _email_from_id_token(id_token: str) -> str:
    """Адрес из id_token (получен напрямую от Google по TLS — подпись не проверяем, это только подпись к ящику)."""
    try:
        part = id_token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return str(data.get("email", "")).lower()
    except Exception:  # noqa: BLE001
        return ""


def del_password(address: str):
    if TEST_IMAP:
        _test_vault.pop(address, None)
        return
    try:
        _kr().delete_password(KEYRING_SERVICE, address)
    except Exception:
        pass


# ------------------------------------------------------------------ файлы
def _read_json(p: Path, default):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(p: Path, obj):
    USER.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(p)


def load_settings() -> dict:
    return {**DEFAULTS, **_read_json(SETTINGS, {})}


def log_decision(rec: dict):
    USER.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_log(n: int = 50) -> list:
    try:
        lines = LOG.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out = []
    for l in lines[-n:][::-1]:
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


FEEDBACK = USER / "mail_feedback.csv"
FB_FIELDS = ["time", "gmid", "from", "subject_hash", "model_folder", "user_folder", "source"]


def rule_target(addr: str) -> str:
    """Правило «так же для всех писем этого отправителя»: общие почтовые сервисы (gmail.com, mail.ru…) — только адрес,
    остальные — весь домен отправителя."""
    addr = (addr or "").lower()
    dom = addr.split("@")[-1]
    from common.sender_check import FREE_MAIL, regdom
    rd = regdom(addr) or dom
    return addr if (not rd or rd in FREE_MAIL) else rd


def record_feedback(gmid, sender, subject_hash, model_folder, user_folder, source):
    """1.18: решения пользователя для дообучения (как отметки сайтов). Без текстов: текст письма при обучении
    берётся заново из ящика по gmid."""
    USER.mkdir(parents=True, exist_ok=True)
    first = not FEEDBACK.exists()
    with FEEDBACK.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if first:
            w.writerow(FB_FIELDS)
        w.writerow([time.strftime("%Y-%m-%d %H:%M"), gmid, sender, subject_hash, model_folder or "", user_folder, source])
    first = not CORR.exists()
    with CORR.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if first:
            w.writerow(["time", "from", "subject_hash", "model_folder", "user_folder"])
        w.writerow([time.strftime("%Y-%m-%d %H:%M"), sender, subject_hash, model_folder or "", user_folder])


def feedback_count() -> dict:
    last = {}
    try:
        with FEEDBACK.open(encoding="utf-8") as f:
            for r in csv.DictReader(f):
                last[r["gmid"] or r["subject_hash"]] = r
    except OSError:
        pass
    vals = list(last.values())
    return {"decisions": len(vals), "review": sum(v["source"] == "review" for v in vals),
            "gmail": sum(v["source"] == "gmail" for v in vals)}


def today_summary() -> dict:
    day = time.strftime("%Y-%m-%d")
    s = {f: 0 for f in MR.FOLDERS}
    s["unsure"] = 0
    try:
        for l in LOG.read_text(encoding="utf-8").splitlines():
            if not l.startswith('{"time": "' + day):
                continue
            r = json.loads(l)
            if r.get("dry") or r.get("action") in ("connect", "cleanup", "move_existing"):
                continue
            s[r.get("folder") or "unsure"] += 1
    except (OSError, ValueError):
        pass
    return s


# ------------------------------------------------------------------ модель
class MailModel:
    """Нейросеть на 4 папки. Грузится по требованию (первое письмо или включение сторожа)."""

    def __init__(self, model_dir: Path = MODEL_DIR):
        self.dir = Path(model_dir)
        self.ready, self.error, self.device = False, None, None
        self.lock = threading.Lock()
        self._loading = False

    def available(self) -> bool:
        return (self.dir / "config.json").exists()

    def load_async(self):
        if self.ready or self._loading or not self.available():
            return
        self._loading = True
        threading.Thread(target=self._load, daemon=True).start()

    def _load(self):
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            t0 = time.time()
            self.torch = torch
            self.device = "cuda" if torch.cuda.is_available() else "cpu"
            if self.device == "cuda":
                try:
                    (torch.ones(2, device="cuda") * 2).sum().item()
                except Exception:
                    self.device = "cpu"
            self.tok = AutoTokenizer.from_pretrained(self.dir)
            dtype = torch.float16 if self.device == "cuda" else torch.float32
            self.model = AutoModelForSequenceClassification.from_pretrained(self.dir, dtype=dtype).to(self.device).eval()
            self.labels = [self.model.config.id2label[i] for i in range(self.model.config.num_labels)]
            self.ready = True
            print(f"[почта] модель на 4 папки готова ({self.device}, {time.time() - t0:.1f} с)", flush=True)
        except Exception as e:
            self.error = f"{type(e).__name__}: {e}"
            print(f"[почта] модель на 4 папки не загрузилась: {self.error}", flush=True)
        finally:
            self._loading = False

    def predict(self, text: str):
        if not self.ready:
            return None
        with self.lock, self.torch.inference_mode():
            enc = self.tok(text, truncation=True, max_length=256, return_tensors="pt").to(self.device)
            p = self.torch.softmax(self.model(**enc).logits.float(), -1)[0].tolist()
        return dict(zip(self.labels, p))


def classify(m: dict, model: MailModel, contacts=frozenset(), owner="", rules=None) -> dict:
    probs = model.predict(MR.model_text(m)) if model is not None else None
    return MR.decide(m, probs, contacts, owner, rules)


# ------------------------------------------------------------------ IMAP
FETCH_RE = re.compile(rb"UID (\d+)")
GMID_RE = re.compile(rb"X-GM-MSGID (\d+)")
LABELS_RE = re.compile(rb"X-GM-LABELS \((.*?)\)(?: |$|\))")
FLAGS_RE = re.compile(rb"FLAGS \((.*?)\)")


def _split_labels(raw: bytes) -> list:
    items = re.findall(rb'"((?:[^"\\]|\\.)*)"|(\S+)', raw)
    out = []
    for q, p in items:
        v = (q or p).decode("utf-8", "replace").replace('\\"', '"').replace("\\\\", "\\")
        out.append(imap_utf7_decode(v))
    return out


class Imap:
    def __init__(self, provider: str, address: str, password: str, host=None, port=None, use_ssl=None, timeout=30,
                 oauth_token: str = None):
        pr = PROVIDERS[provider]
        self.labels = pr["labels"]
        host, port = host or pr["host"], port or pr["port"]
        use_ssl = pr["ssl"] if use_ssl is None else use_ssl
        if use_ssl:
            self.M = imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=timeout)
        else:
            self.M = imaplib.IMAP4(host, port, timeout=timeout)
        if oauth_token:      # 1.16.1: вход через Google OAuth (XOAUTH2), без пароля приложения
            s = f"user={address}\x01auth=Bearer {oauth_token}\x01\x01".encode()
            self.M.authenticate("XOAUTH2", lambda _: s)
        else:
            self.M.login(address, password)
        self._folders = None
        self.on_drop = None     # 1.17.1: переподключение при обрыве (задаёт сторож)
        self.cur = ("INBOX", False)

    def close(self):
        try:
            self.M.logout()
        except Exception:
            pass

    def folders(self) -> dict:
        """Особые папки по атрибутам (\\All, \\Trash, \\Sent, \\Junk) — их имена в Gmail зависят от языка."""
        if self._folders is None:
            res = {}
            typ, data = self.M.list()
            for line in data or []:
                if not isinstance(line, bytes):
                    continue
                m = re.match(rb'\((.*?)\) "(.*?)" (.*)$', line)
                if not m:
                    continue
                flags, name = m.group(1).decode(), m.group(3).decode().strip()
                name = name[1:-1] if name.startswith('"') else name
                for a in ("\\All", "\\Trash", "\\Sent", "\\Junk"):
                    if a in flags:
                        res[a] = name
            self._folders = res
        return self._folders

    def _uid(self, *args):
        """1.17.1: команда UID с переподключением — Gmail рвёт долгие соединения (EOF/BYE). on_drop (задаёт сторож)
        заменяет self.M новым входом и открывает ту же папку; команда повторяется, до 4 попыток."""
        for attempt in range(5):
            try:
                return self.M.uid(*args)
            except (imaplib.IMAP4.abort, OSError, ssl.SSLError) as e:
                if attempt == 4 or not self.on_drop:
                    raise
                wait = min(30, 2 * (2 ** attempt))
                print(f"[почта] соединение оборвалось ({type(e).__name__}), переподключение через {wait} с", flush=True)
                time.sleep(wait)
                self.on_drop(self)

    def select(self, name="INBOX", readonly=False):
        self.cur = (name, readonly)
        typ, data = self.M.select('"' + name + '"' if " " in name and not name.startswith('"') else name, readonly=readonly)
        if typ != "OK":
            raise RuntimeError(f"не открывается папка {imap_utf7_decode(name)}")
        typ, d2 = self.M.response("UIDVALIDITY")
        return int(d2[0]) if d2 and d2[0] else 0

    def uid_search(self, *crit) -> list:
        typ, data = self._uid("SEARCH", *crit)
        return [int(x) for x in (data[0] or b"").split()] if typ == "OK" else []

    def fetch(self, uids: list, what: str) -> dict:
        """uid -> {"raw": bytes|None, "labels": [...], "gmid": str, "flags": str}"""
        out = {}
        if not uids:
            return out
        typ, data = self._uid("FETCH", ",".join(map(str, uids)), what)
        for item in data or []:
            head, raw = (item[0], item[1]) if isinstance(item, tuple) else (item, None)
            if not isinstance(head, bytes):
                continue
            mu = FETCH_RE.search(head)
            if not mu:
                continue
            uid = int(mu.group(1))
            r = out.setdefault(uid, {"raw": None, "labels": [], "gmid": "", "flags": ""})
            if raw is not None:
                r["raw"] = raw
            mg, ml, mf = GMID_RE.search(head), LABELS_RE.search(head), FLAGS_RE.search(head)
            if mg:
                r["gmid"] = mg.group(1).decode()
            if ml:
                r["labels"] = _split_labels(ml.group(1))
            if mf:
                r["flags"] = mf.group(1).decode()
        return out

    def add_label(self, uid: int, name: str):
        return self._uid("STORE", str(uid), "+X-GM-LABELS", "(" + label_arg(name) + ")")

    def remove_inbox(self, uid):
        """Убрать из «Входящих» (архив Gmail). Если открыта сама папка INBOX, Gmail игнорирует снятие её метки
        через X-GM-LABELS — тогда письмо переносится во «Вся почта» (метки сохраняются). uid — число или «1,2,3»."""
        if self.cur[0].upper() == "INBOX" and self.folders().get("\\All"):
            return self._uid("MOVE", str(uid), '"' + self.folders()["\\All"] + '"')
        return self._uid("STORE", str(uid), "-X-GM-LABELS", "(\\Inbox)")

    def move(self, uid: int, folder: str):
        typ, _ = self._uid("MOVE", str(uid), '"' + folder + '"')
        if typ != "OK":      # сервер без MOVE: копия + пометка на удаление в исходной папке
            self.M.uid("COPY", str(uid), '"' + folder + '"')
            self.M.uid("STORE", str(uid), "+FLAGS", "(\\Deleted)")
            self.M.expunge()


# ------------------------------------------------------------------ сторож
class MailWatch:
    def __init__(self, model: MailModel = None, imap_factory=None):
        self.model = model or MailModel()
        self.imap_factory = imap_factory      # для тестов: поддельный сервер
        self.lock = threading.Lock()
        self.status = {"running": False, "last_run": None, "last_error": None, "last_count": 0, "progress": None, "counts": None}
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self.settings = load_settings()
        self.oauth = {"state": "idle", "error": None, "expired": False}     # idle | waiting | ok | error
        self._oauth_flow = None          # для тестов: функция вместо настоящего окна Google
        self._token = {"value": None, "exp": 0}
        self._conn = {"im": None}       # 1.17.1: текущее IMAP-соединение прохода (меняется при переподключении)
        if self.settings["connected"] and self.settings["mode"] != "off":
            self.model.load_async()

    # -------------------------------------------- настройки и подключение
    def public_status(self) -> dict:
        s = self.settings
        return {"provider": s["provider"], "address": s["address"], "connected": s["connected"], "mode": s["mode"],
                "cleanup": s["cleanup"], "cleanup_days": s["cleanup_days"], "interval_min": s["interval_min"],
                "has_password": bool(s["address"] and (oauth_load(s["address"]) if s.get("auth") == "oauth"
                                                       else get_password(s["address"]))) if s["connected"] else False,
                "auth": s.get("auth", "password"), "oauth_available": CLIENT_FILE.exists() or bool(TEST_IMAP and self._oauth_flow),
                "oauth_state": self.oauth["state"], "oauth_error": self.oauth["error"],
                "needs_relogin": self.oauth["expired"],
                "model": "ready" if self.model.ready else ("error" if self.model.error else
                                                          ("loading" if self.model._loading else
                                                           ("off" if self.model.available() else "missing"))),
                "today": today_summary(), **self.status}

    def save(self):
        _write_json(SETTINGS, self.settings)

    def connect(self, address: str, password: str, provider: str = "gmail") -> dict:
        address = (address or "").strip().lower()
        if not re.fullmatch(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", address):
            return {"ok": False, "error": "неверный адрес почты"}
        if provider not in PROVIDERS or not PROVIDERS[provider]["enabled"]:
            return {"ok": False, "error": "этот почтовый сервис пока не поддерживается"}
        password = re.sub(r"\s+", "", password or "")      # Google показывает пароль приложения группами по 4
        if not password:
            return {"ok": False, "error": "нужен пароль приложения"}
        try:
            im = self._open(provider, address, password)
            im.close()
        except imaplib.IMAP4.error:
            return {"ok": False, "error": "Gmail не принял адрес или пароль приложения. Нужен именно пароль "
                                          "приложения (16 букв), а не обычный пароль; IMAP должен быть включён."}
        except OSError as e:
            return {"ok": False, "error": f"нет связи с почтовым сервером ({type(e).__name__})"}
        set_password(address, password)
        old = self.settings.get("address")
        if old and old != address:
            del_password(old)
        self.settings.update(address=address, provider=provider, connected=True)
        self.save()
        self.model.load_async()
        self.wake()
        return {"ok": True, **self.public_status()}

    def disconnect(self) -> dict:
        if self.settings.get("address"):
            del_password(self.settings["address"])
            oauth_delete(self.settings["address"])
        self.settings.update(connected=False, auth="password")
        self._token = {"value": None, "exp": 0}
        self.oauth.update(state="idle", error=None, expired=False)
        self.save()
        return {"ok": True, **self.public_status()}

    # -------------------------------------------- вход через Google OAuth (1.16.1)
    def oauth_start(self) -> dict:
        """Запускает окно согласия Google (InstalledAppFlow на 127.0.0.1, свободный порт) в отдельном потоке.
        Страница «Почта» опрашивает /mail/status, пока oauth_state = waiting."""
        if self.oauth["state"] == "waiting":
            return {"ok": True, **self.public_status()}
        if not CLIENT_FILE.exists() and not self._oauth_flow:
            return {"ok": False, "error": "нет файла клиента Google: private\\google_client.json (см. инструкцию)"}
        self.oauth.update(state="waiting", error=None)
        threading.Thread(target=self._oauth_run, daemon=True, name="mail-oauth").start()
        return {"ok": True, **self.public_status()}

    def _oauth_run(self):
        try:
            if self._oauth_flow:                          # тест: без браузера и без Google
                creds = self._oauth_flow()
            else:
                from google_auth_oauthlib.flow import InstalledAppFlow
                flow = InstalledAppFlow.from_client_secrets_file(str(CLIENT_FILE), scopes=OAUTH_SCOPES)
                # клиент «Компьютерное приложение» — любой свободный порт; «Веб-приложение» — фиксированный адрес
                # возврата http://127.0.0.1:8790/, его нужно добавить в «Разрешённые URI перенаправления»
                web = "web" in json.loads(CLIENT_FILE.read_text(encoding="utf-8-sig"))
                creds = flow.run_local_server(
                    host="127.0.0.1", port=OAUTH_WEB_PORT if web else 0, open_browser=True, timeout_seconds=300,
                    authorization_prompt_message="", access_type="offline", prompt="consent",
                    success_message="Готово: Фишинг-щит подключён к Gmail. Это окно можно закрыть.")
            address = _email_from_id_token(getattr(creds, "id_token", "") or "") or self.settings.get("address", "")
            if not address or not creds.refresh_token:
                raise RuntimeError("Google не вернул адрес или refresh-токен")
            data = {"refresh_token": creds.refresh_token, "client_id": creds.client_id,
                    "client_secret": creds.client_secret, "token_uri": creds.token_uri}
            # проверка входа в IMAP тем же токеном
            im = self._open(self.settings.get("provider", "gmail"), address, "", oauth_token=creds.token)
            im.close()
            old = self.settings.get("address")
            if old and old != address:
                del_password(old)
                oauth_delete(old)
            oauth_save(address, data)
            self._token = {"value": creds.token, "exp": time.time() + 3000}
            self.settings.update(address=address, provider="gmail", connected=True, auth="oauth")
            self.save()
            self.oauth.update(state="ok", error=None, expired=False)
            self.status["last_error"] = None
            log_decision({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": "", "subject_hash": "", "folder": None,
                          "conf": 1.0, "by": "user", "action": "connect", "reason": f"вход через Google: {address}"})
            self.model.load_async()
            self.wake()
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            if "timeout" in msg.lower() or "timed out" in msg.lower():
                msg = "окно Google закрыто или не подтверждено за 5 минут"
            elif "redirect_uri" in msg.lower() or "mismatch" in msg.lower():
                msg = ("Google не принял адрес возврата: в клиенте «Веб-приложение» добавьте в «Разрешённые URI "
                       f"перенаправления» http://127.0.0.1:{OAUTH_WEB_PORT}/ или создайте клиент «Компьютерное приложение»")
            elif isinstance(e, imaplib.IMAP4.error):
                msg = "Google выдал доступ, но Gmail не пустил по IMAP: проверьте, что IMAP включён в настройках Gmail"
            self.oauth.update(state="error", error=msg[:300])
            print(f"[почта] вход через Google не удался: {type(e).__name__}: {msg[:200]}", flush=True)

    def _access_token(self) -> str:
        """Действующий access-токен (обновляется по refresh-токену). None — вход истёк или отозван."""
        if self._token["value"] and time.time() < self._token["exp"] - 60:
            return self._token["value"]
        data = oauth_load(self.settings.get("address", ""))
        if not data:
            return None
        try:
            from google.auth.transport.requests import Request
            from google.oauth2.credentials import Credentials
            c = Credentials(None, refresh_token=data["refresh_token"], token_uri=data.get("token_uri"),
                            client_id=data["client_id"], client_secret=data["client_secret"], scopes=OAUTH_SCOPES)
            c.refresh(Request())
        except Exception as e:  # noqa: BLE001  invalid_grant: токен истёк (режим «Тестирование» — 7 дней) или отозван
            print(f"[почта] обновление токена Google: {type(e).__name__}", flush=True)
            self.oauth.update(expired=True)
            return None
        self.oauth["expired"] = False
        exp = c.expiry.timestamp() if getattr(c, "expiry", None) else time.time() + 3000
        self._token = {"value": c.token, "exp": exp}
        return c.token

    def update_settings(self, data: dict) -> dict:
        if "mode" in data:
            if data["mode"] not in MODES:
                return {"ok": False, "error": "неизвестный режим"}
            self.settings["mode"] = data["mode"]
        if "cleanup" in data:
            self.settings["cleanup"] = bool(data["cleanup"])
        if "cleanup_days" in data:
            self.settings["cleanup_days"] = max(7, min(365, int(data["cleanup_days"])))
        self.save()
        if self.settings["mode"] != "off":
            self.model.load_async()
        return {"ok": True, **self.public_status()}

    # -------------------------------------------- цикл
    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, daemon=True, name="mail-watch")
            self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def wake(self):
        self._wake.set()

    def _loop(self):
        time.sleep(5)
        while not self._stop.is_set():
            s = self.settings
            if s["connected"] and s["mode"] != "off":
                self.run_once()
            self._wake.wait(timeout=max(1, int(s.get("interval_min", 5))) * 60)
            self._wake.clear()

    def _open(self, provider, address, password, oauth_token=None):
        kw = {"oauth_token": oauth_token} if oauth_token else {}
        if self.imap_factory:
            return self.imap_factory(provider, address, password, **kw)
        if TEST_IMAP:
            h, p = TEST_IMAP.rsplit(":", 1)
            if h not in ("127.0.0.1", "localhost"):
                raise RuntimeError("PG_MAIL_TEST_IMAP: только локальный поддельный сервер")
            return Imap(provider, address, password, host=h, port=int(p), use_ssl=False, **kw)
        return Imap(provider, address, password, **kw)

    def run_once(self, wait_model: float = 60.0, backfill: str = None) -> dict:
        """backfill: None — обычный проход по новым письмам; "inbox" / "all" — разбор всей почты (1.17)."""
        if not self.lock.acquire(blocking=False):
            return {"ok": False, "error": "проход уже идёт"}
        try:
            s = self.settings
            if not s["connected"]:
                return {"ok": False, "error": "почта не подключена"}
            token = None
            if s.get("auth") == "oauth":
                pw = ""
                token = self._access_token()
                if not token:
                    self.status["last_error"] = OAUTH_EXPIRED
                    return {"ok": False, "error": OAUTH_EXPIRED}
            else:
                pw = get_password(s["address"])
                if not pw:
                    self.status["last_error"] = "нет пароля приложения: подключите почту заново"
                    return {"ok": False, "error": self.status["last_error"]}
            self.model.load_async()
            t0 = time.time()
            while not self.model.ready and self.model.available() and not self.model.error and time.time() - t0 < wait_model:
                time.sleep(0.5)
            self.status["running"] = True
            im = self._open(s["provider"], s["address"], pw, oauth_token=token)
            im.on_drop = self._relogin
            try:
                st = _read_json(STATE, {})
                self._ensure_labels(im)
                if backfill:
                    n = self._process_inbox(im, st, backfill=backfill)
                else:
                    n = self._process_inbox(im, st)
                    self._check_corrections(im, st)
                    if s["cleanup"]:
                        self._cleanup(im, st)
                cur = self._conn.get("im") or im
                # 1.18, один раз: после «Разобрать всю почту» оставшиеся без меток письма — это «не уверен» → «Проверить»
                if not backfill and not st.get("unsure_tagged_v118") and st.get("bf_seen") and cur.labels:
                    self._tag_unsure_existing(cur, s["address"])
                    st["unsure_tagged_v118"] = True
                if cur.labels:
                    self.status["counts"] = self._label_counts(cur)
                _write_json(STATE, st)
            finally:
                for c in {id(im): im, id(self._conn.get("im")): self._conn.get("im")}.values():
                    if c is not None:
                        try:
                            c.close()
                        except Exception:  # noqa: BLE001
                            pass
                self._conn["im"] = None
            self.status.update(last_run=time.strftime("%Y-%m-%d %H:%M:%S"), last_error=None, last_count=n)
            if backfill:
                self.status["progress"] = f"готово: разобрано {n} писем"
            return {"ok": True, "processed": n, **self.public_status()}
        except Exception as e:
            self.status["last_error"] = f"{type(e).__name__}: {str(e)[:200]}"
            print(f"[почта] ошибка прохода: {self.status['last_error']}", flush=True)
            return {"ok": False, "error": self.status["last_error"]}
        finally:
            self.status["running"] = False
            self.lock.release()

    def _reopen(self, folder: str) -> Imap:
        """Новое соединение после обрыва: токен Google обновляется заново, папка открывается та же."""
        s = self.settings
        token, pw = None, ""
        if s.get("auth") == "oauth":
            self._token = {"value": None, "exp": 0}
            token = self._access_token()
            if not token:
                raise RuntimeError(OAUTH_EXPIRED)
        else:
            pw = get_password(s["address"]) or ""
        im = self._open(s["provider"], s["address"], pw, oauth_token=token)
        im.on_drop = self._relogin
        im.select(folder)
        return im

    def _relogin(self, im: Imap):
        """Обрыв посреди команды: новый вход (с новым токеном Google) в тот же объект, та же папка."""
        try:
            im.M.shutdown()
        except Exception:  # noqa: BLE001
            pass
        new = self._reopen(im.cur[0])
        im.M = new.M

    def _ensure_labels(self, im: Imap):
        """1.17: все 4 метки создаются сразу, чтобы были видны в Gmail, даже если писем в них ещё нет."""
        if not im.labels:
            return
        for name in list(GMAIL_LABEL.values()) + [UNSURE_LABEL]:
            try:
                im.M.create(label_arg(name))       # уже есть — Gmail отвечает NO, это не ошибка
            except Exception:  # noqa: BLE001
                pass

    def backfill_start(self, scope: str = "inbox") -> dict:
        """Разовый разбор всей почты в фоне (кнопка «Разобрать всю почту»). Уже размеченные письма пропускаются,
        поэтому после перерыва проход можно запустить снова — он продолжит с неразобранных."""
        if scope not in ("inbox", "all"):
            return {"ok": False, "error": "неизвестная область"}
        if not self.settings.get("connected"):
            return {"ok": False, "error": "почта не подключена"}
        if self.lock.locked():
            return {"ok": False, "error": "проход уже идёт, подождите"}
        self.status["progress"] = "подготовка…"
        threading.Thread(target=self.run_once, kwargs={"backfill": scope}, daemon=True, name="mail-backfill").start()
        return {"ok": True, "started": True, **self.public_status()}

    # -------------------------------------------- 1.18: «Требуют решения» — письма «не уверен»
    def _label_counts(self, im: Imap) -> dict:
        """Сколько писем на каждой метке сейчас (по ящику, а не по журналу)."""
        out = {}
        for key, name in list(GMAIL_LABEL.items()) + [("unsure", UNSURE_LABEL)]:
            try:
                typ, d = im.M.select(label_arg(name), readonly=True)
                out[key] = int(d[0]) if typ == "OK" else 0
            except Exception:  # noqa: BLE001
                out[key] = None
        return out

    def _tag_unsure_existing(self, im: Imap, owner: str):
        """Один раз после обновления до 1.18: письма во «Входящих» без наших меток получают «Проверить»."""
        im.select("INBOX")
        allu = im.uid_search("ALL")
        ours = set(GMAIL_LABEL.values()) | {UNSURE_LABEL}
        todo = []
        for j in range(0, len(allu), 1000):
            for u, r in im.fetch(allu[j:j + 1000], "(UID X-GM-LABELS)").items():
                if not set(r["labels"]) & ours:
                    todo.append(u)
        import email as _email
        for j in range(0, len(todo), 200):
            for u, r in im.fetch(todo[j:j + 200], "(UID BODY.PEEK[HEADER.FIELDS (FROM)])").items():
                frm = _email.utils.parseaddr(MR.hdr(_email.message_from_bytes(r["raw"] or b"").get("From")))[1].lower()
                if frm and frm != owner:
                    im.add_label(u, UNSURE_LABEL)
        return len(todo)

    def _fresh(self, folder: str) -> Imap:
        im = self._reopen(folder)
        return im

    def review_list(self, limit: int = 50) -> dict:
        """Письма с меткой «Проверить»: отправитель, тема, дата, предположение сторожа. Темы только в ответе
        странице (не пишутся ни в журнал, ни в файлы)."""
        if not self.settings.get("connected"):
            return {"ok": False, "error": "почта не подключена", "items": []}
        import email as _email
        guesses = {}
        for r in read_log(5000):
            if r.get("gmid") and r["gmid"] not in guesses:
                guesses[r["gmid"]] = r
        im = self._fresh(imap_utf7(UNSURE_LABEL))
        try:
            uids = im.uid_search("ALL")
            total = len(uids)
            got = im.fetch(uids[-limit:], "(UID X-GM-MSGID BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
        finally:
            im.close()
        items = []
        for u in sorted(got, reverse=True):
            r = got[u]
            msg = _email.message_from_bytes(r["raw"] or b"")
            name, addr = _email.utils.parseaddr(MR.hdr(msg.get("From")))
            g = guesses.get(r["gmid"], {})
            try:
                date = _email.utils.parsedate_to_datetime(msg.get("Date")).strftime("%Y-%m-%d %H:%M")
            except Exception:  # noqa: BLE001
                date = ""
            items.append({"gmid": r["gmid"], "from": addr.lower(), "name": name[:80], "subject": MR.hdr(msg.get("Subject"))[:200],
                          "date": date, "guess": g.get("guess"), "guess_p": g.get("guess_p"),
                          "reason": g.get("reason", ""), "rule_target": rule_target(addr),
                          "link": f"https://mail.google.com/mail/u/0/#all/{int(r['gmid']):x}" if r["gmid"] else ""})
        return {"ok": True, "total": total, "items": items}

    def assign(self, items: list, remember: bool = True) -> dict:
        """Решение пользователя: метка в Gmail, «Проверить» снимается, правило для отправителя (если remember)
        и перекладка уже лежащих писем этого отправителя, запись для дообучения."""
        if not self.settings.get("connected"):
            return {"ok": False, "error": "почта не подключена"}
        items = [x for x in (items or []) if x.get("folder") in MR.FOLDERS and str(x.get("gmid", "")).isdigit()][:200]
        if not items:
            return {"ok": False, "error": "нечего раскладывать"}
        import email as _email
        allm = None
        im = self._fresh("INBOX")
        done, relabeled, rules_made = 0, 0, set()
        try:
            allm = im.folders().get("\\All", "INBOX")
            im.select(allm)
            ours = {GMAIL_LABEL[f]: f for f in MR.FOLDERS}
            for it in items:
                uids = im.uid_search("X-GM-MSGID", str(it["gmid"]))
                if not uids:
                    continue
                r = im.fetch(uids[:1], "(UID X-GM-LABELS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])").get(uids[0])
                if not r:
                    continue
                msg = _email.message_from_bytes(r["raw"] or b"")
                frm = _email.utils.parseaddr(MR.hdr(msg.get("From")))[1].lower()
                old = next((ours[l] for l in r["labels"] if l in ours), None)
                self._set_folder(im, uids[0], r["labels"], it["folder"])
                record_feedback(str(it["gmid"]), frm, MR.subject_hash(MR.hdr(msg.get("Subject"))), old, it["folder"], "review")
                done += 1
                if remember and frm:
                    target = rule_target(frm)
                    if target not in rules_made:
                        try:
                            MR.add_rule(target, it["folder"], source="review")
                        except ValueError:
                            continue
                        rules_made.add(target)
                        # уже лежащие письма этого отправителя — туда же (не больше 500)
                        same = im.uid_search("FROM", target)[-500:]
                        for j in range(0, len(same), 200):
                            for u, rr in im.fetch(same[j:j + 200], "(UID X-GM-LABELS)").items():
                                if GMAIL_LABEL[it["folder"]] not in rr["labels"]:
                                    self._set_folder(im, u, rr["labels"], it["folder"])
                                    relabeled += 1
                log_decision({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": frm,
                              "subject_hash": MR.subject_hash(MR.hdr(msg.get("Subject"))), "folder": it["folder"],
                              "conf": 1.0, "by": "user", "action": "review", "gmid": str(it["gmid"]),
                              "reason": f"ваше решение: «{MR.FOLDER_RU[it['folder']]}»"
                                        + (f", правило для {rule_target(frm)}" if remember else "")})
        finally:
            im.close()
        return {"ok": True, "assigned": done, "relabeled_same_sender": relabeled, "rules": sorted(rules_made),
                "feedback": feedback_count()}

    def _set_folder(self, im: Imap, uid: int, labels: list, folder: str):
        """Ровно одна из 4 меток + снять «Проверить»; в режиме «перенос» рассылки и фишинг уходят из «Входящих»."""
        for f, name in GMAIL_LABEL.items():
            if f != folder and name in labels:
                im._uid("STORE", str(uid), "-X-GM-LABELS", "(" + label_arg(name) + ")")
        if UNSURE_LABEL in labels:
            im._uid("STORE", str(uid), "-X-GM-LABELS", "(" + label_arg(UNSURE_LABEL) + ")")
        im.add_label(uid, GMAIL_LABEL[folder])
        if self.settings.get("mode") == "move":
            if folder in ("newsletters", "phishing"):
                im.remove_inbox(uid)

    def _contacts(self, im: Imap, st: dict):
        """Адреса, которым вы писали (из «Отправленных»), обновляются раз в сутки. Хранятся только здесь."""
        c = _read_json(CONTACTS, {})
        if c.get("day") == time.strftime("%Y-%m-%d") and c.get("address") == self.settings["address"]:
            return set(c.get("contacts", [])), c.get("owner", "")
        sent = im.folders().get("\\Sent")
        addrs = set()
        if sent:
            im.select(sent, readonly=True)
            uids = im.uid_search("ALL")[-500:]
            for i in range(0, len(uids), 100):
                for r in im.fetch(uids[i:i + 100], "(UID BODY.PEEK[HEADER.FIELDS (TO CC)])").values():
                    if r["raw"]:
                        import email
                        msg = email.message_from_bytes(r["raw"])
                        addrs.update(MR._addrs(msg.get("To")) + MR._addrs(msg.get("Cc")))
        owner = self.settings["address"]
        addrs.discard(owner)
        _write_json(CONTACTS, {"day": time.strftime("%Y-%m-%d"), "address": owner, "owner": owner,
                               "contacts": sorted(addrs)})
        return addrs, owner

    def _process_inbox(self, im: Imap, st: dict, backfill: bool = False) -> int:
        s = self.settings
        contacts, owner = self._contacts(im, st)
        rules = MR.load_rules()["rules"]
        if backfill == "all":
            im.select(im.folders().get("\\All", "INBOX"))
            validity = st.get("uidvalidity")
        else:
            validity = im.select("INBOX")
        if not backfill and st.get("uidvalidity") != validity:
            st.update(uidvalidity=validity, last_uid=0)
        last = int(st.get("last_uid", 0))
        if backfill:      # 20.11: «Разобрать всю почту» — письма без наших меток, ещё не просмотренные этим разбором
            seen = set(st.setdefault("bf_seen", {}).setdefault(backfill, []))
            allu = im.uid_search("ALL")
            ours_set = set(GMAIL_LABEL.values())
            moved_out = []
            uids = []
            for j in range(0, len(allu), 1000):
                for u, r in im.fetch(allu[j:j + 1000], "(UID X-GM-LABELS)").items():
                    if u not in seen and not (set(r["labels"]) & ours_set):
                        uids.append(u)
                    elif (s["mode"] == "move" and "\\Inbox" in r["labels"]
                          and {GMAIL_LABEL["newsletters"], GMAIL_LABEL["phishing"]} & set(r["labels"])):
                        moved_out.append(u)     # 1.18.1: режим «перенос» — уже размеченные рассылки/фишинг из «Входящих»
        elif last == 0:     # первый проход: только письма за последние дни, старое не трогаем
            since = (datetime.now() - timedelta(days=s["first_days"])).strftime("%d-%b-%Y")
            uids = im.uid_search("SINCE", since)
        else:
            uids = [u for u in im.uid_search("UID", f"{last + 1}:*") if u > last]
        if backfill and moved_out:      # пачками по 500 — быстро даже для тысяч писем
            self.status["progress"] = f"убираю из «Входящих» {len(moved_out)} рассылок…"
            for j in range(0, len(moved_out), 500):
                im.remove_inbox(",".join(map(str, moved_out[j:j + 500])))
            log_decision({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": "", "subject_hash": "", "folder": None,
                          "conf": 1.0, "by": "rule", "action": "move_existing",
                          "reason": f"режим «перенос»: {len(moved_out)} уже размеченных рассылок и фишинга убраны из «Входящих»"})
        uids = sorted(uids)[-BACKFILL_MAX:] if backfill else sorted(uids)[:200]
        self.status["progress"] = f"0/{len(uids)}" if backfill else None
        recent = st.setdefault("recent", {})
        n = 0
        folder = (im.folders().get("\\All", "INBOX") if backfill == "all" else "INBOX")
        h = self._conn                      # текущее соединение (может смениться при переподключении)
        h["im"] = im
        step = 50 if backfill else 20

        def fetch(ids):
            """1.17.1: Gmail рвёт долгие соединения (EOF/BYE) — переподключаемся и повторяем пачку, до 5 попыток.
            Читаем первые 512 КБ письма: текста и картинок с QR хватает, большие вложения не качаем."""
            for attempt in range(5):
                try:
                    return h["im"].fetch(ids, f"(UID X-GM-MSGID X-GM-LABELS FLAGS BODY.PEEK[]<0.{FETCH_BYTES}>)")
                except (imaplib.IMAP4.abort, OSError, ssl.SSLError) as e:
                    wait = min(30, 2 * (2 ** attempt))
                    print(f"[почта] соединение оборвалось ({type(e).__name__}), повтор через {wait} с", flush=True)
                    time.sleep(wait)
                    try:
                        h["im"].close()
                    except Exception:  # noqa: BLE001
                        pass
                    h["im"] = self._reopen(folder)
            raise RuntimeError("Gmail несколько раз подряд оборвал соединение — попробуйте позже, разбор продолжится с места")

        for i in range(0, len(uids), step):
            batch = fetch(uids[i:i + step])
            im = h["im"]
            if backfill:
                time.sleep(0.3)             # небольшая пауза между пачками — меньше шансов упереться в лимиты Gmail
            for uid in sorted(batch):
                r = batch[uid]
                if not r["raw"]:
                    continue
                ours = [GMAIL_LABEL[f] for f in MR.FOLDERS]
                already = [l for l in r["labels"] if l in ours]
                if already or (backfill and UNSURE_LABEL in r["labels"]):   # уже разобрано — без метки и записи
                    continue
                m = MR.parse_raw(r["raw"])
                if backfill and m["from_addr"] == owner:     # свои отправленные письма во «Вся почта» не трогаем
                    continue
                d = classify(m, self.model, contacts, owner, rules)
                action = "none"
                if d["folder"] and not already and s["mode"] in ("labels", "move"):
                    if im.labels:
                        im.add_label(uid, GMAIL_LABEL[d["folder"]])
                        action = "label"
                        if s["mode"] == "move" and d["folder"] in ("newsletters", "phishing"):
                            im.remove_inbox(uid)
                            action = "label+move"
                    else:   # Mail.ru и др.: папки вместо меток (только режим «перенос»)
                        if s["mode"] == "move":
                            im.move(uid, GMAIL_LABEL[d["folder"]])
                            action = "move"
                elif not d["folder"] and im.labels and s["mode"] in ("labels", "move"):
                    im.add_label(uid, UNSURE_LABEL)          # 1.18: «не уверен» видно и в Gmail — метка «Проверить»
                    action = "review"
                probs = d.get("probs") or {}
                guess = max(probs, key=probs.get) if probs else None
                rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": m["from_addr"],
                       "subject_hash": MR.subject_hash(m["subject"]), "folder": d["folder"], "conf": d["conf"],
                       "reason": d["reason"], "by": d["by"], "action": action,
                       "guess": guess, "guess_p": round(float(probs[guess]), 2) if guess else None, "gmid": r["gmid"]}
                log_decision(rec)
                if r["gmid"] and action != "none" and not backfill:   # 1.18: и «не уверен»; старые письма разбора — нет
                    recent[r["gmid"]] = {"folder": d["folder"], "from": m["from_addr"], "t": time.time(),
                                         "subject_hash": rec["subject_hash"]}
                if backfill and not d["folder"]:      # «не уверен» — запоминаем, чтобы повторный разбор шёл дальше
                    st["bf_seen"][backfill].append(uid)
                n += 1
            if not backfill:
                st["last_uid"] = max(uids[:i + step])
            else:
                self.status["progress"] = f"{min(i + step, len(uids))}/{len(uids)}"
        # помним свои решения 14 дней — чтобы заметить, если вы переставили метку
        cut = time.time() - 14 * 86400
        keep = sorted(((k, v) for k, v in recent.items() if v["t"] >= cut), key=lambda kv: kv[1]["t"])[-300:]
        st["recent"] = dict(keep)      # 1.18.1: не больше 300 — проверка переносов занимает секунды
        return n

    def _check_corrections(self, im: Imap, st: dict):
        if not im.labels or not st.get("recent"):
            return
        allm = im.folders().get("\\All")
        if not allm:
            return
        im.select(allm)
        ours = {GMAIL_LABEL[f]: f for f in MR.FOLDERS}
        for gmid, v in list(st["recent"].items())[-300:]:
            uids = im.uid_search("X-GM-MSGID", gmid)
            if not uids:
                continue
            r = im.fetch(uids[:1], "(UID X-GM-LABELS)").get(uids[0])
            if not r:
                continue
            now = [ours[l] for l in r["labels"] if l in ours]
            if now and v["folder"] not in now:
                new = now[0]
                ur = MR.user_rule(v["from"], MR.load_rules()["rules"])
                if ur and ur["folder"] == new:      # метку поставило ваше правило (раскладка «Требуют решения»), не новое решение
                    v["folder"] = new
                    continue
                target = rule_target(v["from"])
                try:
                    MR.add_rule(target, new, source="correction")
                except ValueError:
                    pass
                if UNSURE_LABEL in r["labels"]:
                    im._uid("STORE", str(uids[0]), "-X-GM-LABELS", "(" + label_arg(UNSURE_LABEL) + ")")
                record_feedback(gmid, v["from"], v.get("subject_hash", ""), v["folder"], new, "gmail")
                was = f"из «{MR.FOLDER_RU[v['folder']]}»" if v["folder"] else "без папки («не уверен»)"
                log_decision({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": v["from"],
                              "subject_hash": v.get("subject_hash", ""), "folder": new, "conf": 1.0,
                              "reason": f"вы перенесли письмо {was} в «{MR.FOLDER_RU[new]}» — создано правило для {target}",
                              "by": "user", "action": "correction"})
                v["folder"] = new

    def _cleanup(self, im: Imap, st: dict):
        """Раз в сутки: «Рассылки» старше N дней, непрочитанные, без звёздочки → Корзина."""
        if st.get("cleanup_day") == time.strftime("%Y-%m-%d") or not im.labels:
            return
        allm, trash = im.folders().get("\\All"), im.folders().get("\\Trash")
        if not allm or not trash:
            return
        # метку открываем как папку: поиск X-GM-LABELS с кириллицей Gmail не выполняет (проверено 20.11)
        try:
            im.select(imap_utf7(GMAIL_LABEL["newsletters"]))
        except RuntimeError:
            return
        before = (datetime.now() - timedelta(days=self.settings["cleanup_days"])).strftime("%d-%b-%Y")
        uids = im.uid_search("UNSEEN", "UNFLAGGED", "BEFORE", before)
        rules = MR.load_rules()["rules"]
        moved = 0
        for i in range(0, len(uids[:500]), 50):
            got = im.fetch(uids[i:i + 50], "(UID X-GM-LABELS BODY.PEEK[HEADER.FIELDS (FROM)])")
            for uid, r in got.items():
                if GMAIL_LABEL["phishing"] in r["labels"] or GMAIL_LABEL["people"] in r["labels"] \
                        or GMAIL_LABEL["important"] in r["labels"]:
                    continue
                import email
                frm = email.utils.parseaddr(MR.hdr(email.message_from_bytes(r["raw"] or b"").get("From")))[1].lower()
                ru = MR.user_rule(frm, rules)
                if ru and ru["folder"] in ("keep", "people", "important"):
                    continue
                im.move(uid, trash)
                moved += 1
        st["cleanup_day"] = time.strftime("%Y-%m-%d")
        if moved:
            log_decision({"time": time.strftime("%Y-%m-%d %H:%M:%S"), "from": "", "subject_hash": "",
                          "folder": "newsletters", "conf": 1.0, "by": "rule", "action": "cleanup",
                          "reason": f"очистка: {moved} непрочитанных рассылок старше {self.settings['cleanup_days']} дней — в Корзину"})


# ------------------------------------------------------------------ проверка без пароля: выгрузка mbox
def dry_run_mbox(path: str, model: MailModel, limit: int = 300, contacts=frozenset(), owner="") -> dict:
    """Классифицирует письма из .mbox, ничего не меняя в ящике. Возвращает только числа."""
    import mailbox
    counts = {f: 0 for f in MR.FOLDERS}
    counts["unsure"] = 0
    t0 = time.time()
    n = 0
    for msg in mailbox.mbox(path):
        if n >= limit:
            break
        m = MR.parse_raw(msg.as_bytes())
        d = classify(m, model, contacts, owner)
        counts[d["folder"] or "unsure"] += 1
        n += 1
    return {"messages": n, "counts": counts, "ms_per_message": round((time.time() - t0) * 1000 / max(1, n), 1)}
