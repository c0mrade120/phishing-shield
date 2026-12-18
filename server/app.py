"""Локальный сервис проверки «Фишинг-щит» для расширения браузера.

Работает только на этом компьютере (адрес 127.0.0.1); адреса посещённых страниц никуда не отправляет.
Расширение спрашивает сервис, а сервис отвечает вердиктом моделей:
  POST /check_url    {"url": "...", "page": {"has_password", "has_card", "form_actions", "title",
                                              "site_name", "logo_text", "favicon", "hidden_iframes",
                                              "n_links", "ext_links_ratio"}}
  POST /check_email  {"subject": "...", "body": "...", "sender": "...", "sender_name": "...",
                      "headers": "исходные заголовки", "attachments": ["имя.pdf"], "links": [{"href", "text"}]}
  POST /check_link   {"href": "...", "text": "..."}  подсказка при наведении: куда ведёт ссылка
  POST /update_feeds скачать свежие списки OpenPhish и PhishTank (кнопка в окне расширения)
  GET  /health       состояние моделей и списков

Порядок проверки сайта: списки известного фишинга -> белый список -> нейросеть по адресу и
правило брендов -> признаки страницы (common/page_rules.py) -> возраст домена для серой зоны
(common/domain_age.py). В интернет уходят только запросы за списками (по кнопке) и имя домена
для RDAP/WHOIS (только для подозрительных адресов).

Запуск:  python server/app.py   (или run_server.bat в корне проекта)
"""
import argparse
import json
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from common.url_features_v2 import host_of, registered_domain  # noqa: E402
from common.url_utils import normalize_url  # noqa: E402
from common.url_verdict import HOSTING, LEVEL_TEXT, WL, verdict  # noqa: E402
from common import (domain_age, explain, form_check, idn_check, link_expand, link_trace, oauth_check, page_rules,  # noqa: E402
                    risk, sender_check, user_lists)
IDN_WL = frozenset(WL)
from common.url_verdict import GREY  # noqa: E402
from common.phish_feeds import PhishFeeds  # noqa: E402
from common import mail_rules, net_guard  # noqa: E402
from server import mail_watch  # noqa: E402   почтовый сторож на 4 папки (версия 1.14)

VERSION = "1.18.1"
MAIL: "mail_watch.MailWatch" = None

# с 14.11.2026 — модель, дообученная на русских письмах (scripts/32_finetune_email_ru.py);
# откат: вернуть "email_xlm_roberta_base"
EMAIL_MODEL_DIR = ROOT / "models" / "email_xlm_roberta_ru" / "final"
EMAIL_MAX_LEN = 256          # как при обучении (scripts/07_train_email_transformer.py)
EMAIL_MAX_CHARS = 5000       # как при подготовке данных (scripts/03_prepare_emails.py)
MAX_LINKS = 25               # сколько ссылок из письма проверяем
SECRET_HEADER = "X-Phish-Guard"   # обычные сайты не могут прислать этот заголовок без разрешения

# Пороги для писем. Подобраны осторожно: письмо «фишинг» только при уверенной модели.
EMAIL_THR = {"phish_danger": 0.70, "phish_caution": 0.35, "spam": 0.50}
LEVEL_ORDER = ["safe", "notice", "spam", "caution", "danger"]
LEVEL_TEXT_ALL = {**LEVEL_TEXT, "spam": "СПАМ"}


# ----------------------------------------------------------------- модель писем
class EmailModel:
    """XLM-RoBERTa (ham / spam / phishing). Грузится в фоне: 1,1 ГБ, ~10–20 секунд."""

    def __init__(self):
        self.ready = False
        self.error = None
        self.device = None
        self.lock = threading.Lock()
        threading.Thread(target=self._load, daemon=True).start()

    def _load(self):
        try:
            import torch
            from transformers import AutoModelForSequenceClassification, AutoTokenizer
            t0 = time.time()
            self.torch = torch
            self.device = "cuda" if torch.cuda.is_available() else "cpu"
            if self.device == "cuda":
                try:  # старые видеокарты (GTX 9xx/10xx) не поддерживаются сборкой cu128
                    (torch.ones(2, device="cuda") * 2).sum().item()
                except Exception as e:
                    print(f"[сервис] видеокарта недоступна ({type(e).__name__}), работаю на процессоре", flush=True)
                    self.device = "cpu"
            self.tok = AutoTokenizer.from_pretrained(EMAIL_MODEL_DIR)
            dtype = torch.float16 if self.device == "cuda" else torch.float32
            self.model = AutoModelForSequenceClassification.from_pretrained(
                EMAIL_MODEL_DIR, dtype=dtype).to(self.device).eval()
            self.labels = [self.model.config.id2label[i] for i in range(self.model.config.num_labels)]
            self.ready = True
            print(f"[сервис] модель писем готова ({self.device}, {time.time() - t0:.1f} с)", flush=True)
        except Exception as e:  # сервис продолжит проверять сайты
            self.error = f"{type(e).__name__}: {e}"
            print(f"[сервис] модель писем не загрузилась: {self.error}", flush=True)

    def predict(self, text: str) -> dict:
        with self.lock, self.torch.inference_mode():
            enc = self.tok(text, truncation=True, max_length=EMAIL_MAX_LEN, return_tensors="pt").to(self.device)
            p = self.torch.softmax(self.model(**enc).logits.float(), -1)[0].tolist()
        return dict(zip(self.labels, p))


def clean_email_text(text: str) -> str:
    """Та же очистка, что при обучении: теги, ссылки -> URL, адреса -> EMAIL."""
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"https?://\S+", " URL ", text)
    text = re.sub(r"\S+@\S+\.\S+", " EMAIL ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()[:EMAIL_MAX_CHARS]


# ----------------------------------------------------------------- ссылки
DOMAIN_LIKE = re.compile(r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?$", re.I)


def unwrap_redirect(href: str) -> str:
    """Gmail и Google оборачивают ссылки: google.com/url?q=<настоящий адрес>."""
    return link_expand.unwrap(href)     # с версии 1.2: ещё VK, Mail.ru, Facebook, YouTube, Outlook


def regdom_of(url: str) -> str:
    return registered_domain(host_of(normalize_url(url)), private=False)


def check_link(href: str, text: str = "", sender: dict = None) -> dict:
    real = unwrap_redirect(href)
    hit = FEEDS.match(real)
    r = ({"level": "danger", "p": 1.0, "why": f"есть в списке известного фишинга ({hit['source']})"}
         if hit else verdict(real))
    out = {"url": real, "level": r["level"], "p": round(r["p"], 4), "why": r["why"]}
    # подмена: в тексте ссылки написан один сайт, а ведёт она на другой
    # (кроме безобидных случаев: один бренд, сервис рассылок подтверждённого отправителя — sender_check)
    t = (text or "").strip()
    if t and DOMAIN_LIKE.match(t):
        shown, actual = regdom_of(t), regdom_of(real)
        if shown and actual and shown != actual and not sender_check.link_mismatch_ok(shown, actual, sender):
            out["mismatch"] = shown
            if LEVEL_ORDER.index(out["level"]) < LEVEL_ORDER.index("caution"):
                out["level"] = "caution"
            out["why"] = f"в тексте ссылки написано {shown}, а ведёт она на {actual}"
    from common.url_verdict import THR, THR_STRICT
    out["risk"] = risk.fit(int(round(max(risk.anchor(out["p"], GREY, THR, THR_STRICT),
                                         LEVEL_RISK.get(out["level"], 0)))), out["level"])
    return out


def max_level(*levels):
    return max(levels, key=LEVEL_ORDER.index)


def check_hover(data: dict) -> dict:
    """Подсказка при наведении на ссылку: куда она ведёт на самом деле и вердикт для этого адреса.
    Обёртки снимаются без сети. С версии 1.14 сокращатели при наведении НЕ раскрываются: наведение
    курсора не должно порождать запросов в интернет (раскрыть можно анализатором ссылок по правой кнопке)."""
    t0 = time.perf_counter()
    href = str(data.get("href", ""))[:2000]
    text = str(data.get("text", ""))[:200].strip()
    ex = link_expand.expand(href, network=False)
    final = ex["final"]
    r = check_url({"url": final})
    out = {"level": r["level"], "why": r["why"], "p": r["p"], "final": final, "domain": r["domain"],
           "hops": len(ex["chain"]) - 1, "expanded": ex["expanded"], "shortener": ex["shortener"]}
    if text and DOMAIN_LIKE.match(text):
        shown = regdom_of(text)
        if shown and r["domain"] and shown != r["domain"] and not sender_check.same_owner(shown, r["domain"]):
            out["level"] = max_level(out["level"], "caution")
            out["why"] = f"в тексте ссылки написано {shown}, а ведёт она на {r['domain']}"
    if link_expand._is_shortener(final):          # сокращатель: при наведении в сеть не ходим
        # по адресу самого сокращателя модель судить не может: только предупреждаем
        if r.get("source") != "list":
            out["level"] = "notice"
            out["why"] = ("короткая ссылка: куда она ведёт, при наведении не проверяется. Нажмите на ссылку правой "
                          "кнопкой → «Проверить ссылку, не открывая (Фишинг-щит)»")
    out["level_text"] = LEVEL_TEXT_ALL[out["level"]]
    out["risk"] = risk.fit(r.get("risk", 0), out["level"])
    out["ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


def analyze_link(data: dict) -> dict:
    """Пункт 19: анализатор ссылки без открытия — цепочка, конечный адрес, что там, вердикт по шагам."""
    t0 = time.perf_counter()
    href = str(data.get("href", "")).strip()[:2000]
    if not href.lower().startswith(("http://", "https://")):
        href = "https://" + href if href and "://" not in href else href
    if not href.lower().startswith(("http://", "https://")):
        return {"error": "это не адрес сайта (нужно http:// или https://)", "ms": 0, "level": "safe", "domain": ""}

    def chk(u):
        r = check_url({"url": u})
        return {"level": r["level"], "why": r["why"], "risk": r.get("risk", 0), "p": r["p"]}
    out = link_trace.trace(href, chk)
    out["level_text"] = LEVEL_TEXT_ALL.get(out["level"], out["level"])
    out["domain"] = out["final_domain"]
    out["risk"] = risk.fit(max([s.get("risk", 0) for s in out["steps"]] + [LEVEL_RISK.get(out["level"], 0)]), out["level"])
    out["ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return out


def check_links(data: dict) -> dict:
    """Пункт 18: вердикт по адресу для ссылок со страницы (только адреса, без перехода по ним)."""
    t0 = time.perf_counter()
    out = []
    for u in (data.get("urls") or [])[:40]:
        u = str(u)[:1000]
        if not u.lower().startswith(("http://", "https://")):
            continue
        r = check_url({"url": u})
        out.append({"url": u, "domain": r["domain"], "level": r["level"], "why": r["why"], "risk": r.get("risk", 0)})
    return {"links": out, "ms": round((time.perf_counter() - t0) * 1000, 1)}


def check_download(data: dict) -> dict:
    """Пункт 20: скачивание файла — откуда (адрес файла и страница, с которой скачивают) и что за файл.
    Сам файл не проверяется (только сетевая безопасность): решение по источнику и типу."""
    t0 = time.perf_counter()
    url = str(data.get("url", ""))[:2000]
    ref = str(data.get("referrer", ""))[:2000]
    ref_level = str(data.get("ref_level", ""))
    kind = link_trace.file_kind(url, str(data.get("mime", "")), "")
    name = str(data.get("filename", ""))[-200:].replace("\\", "/").rsplit("/", 1)[-1]
    if name:
        k2 = link_trace.file_kind("https://x/" + name, str(data.get("mime", "")), "")
        if k2["kind"] in ("program", "archive") or k2["double_ext"]:
            kind = k2
    # Источник оцениваем по сайту (https://хост/), а не по адресу файла: нейросеть по адресу считает
    # почти любой путь с «.exe» фишинговым (rarlab.com, kaspersky.ru, qbittorrent.org — все «ОПАСНО»).
    # Списки фишинга при этом сверяются с полным адресом файла.
    if url.lower().startswith("http"):
        hit = FEEDS.match(url)
        sp = urlsplit(url)
        src = check_url({"url": f"{sp.scheme}://{sp.netloc}/"})
        if hit:
            src = {**src, "level": "danger", "why": "адрес есть в списке известного фишинга"}
    else:
        src = {"level": "safe", "why": "", "domain": ""}
    reasons, level = [], "safe"
    order = ["safe", "notice", "caution", "danger"]

    def up(lv, why):
        nonlocal level
        reasons.append(why)
        if order.index(lv) > order.index(level):
            level = lv
    if src["level"] in ("caution", "danger"):
        up(src["level"], f"файл скачивается с {src['domain']}: {src['why']}")
    if ref_level in ("caution", "danger") and ref:
        up(ref_level, f"скачивание началось со страницы {regdom_of(ref)}, которую Фишинг-щит считает подозрительной")
    if kind["double_ext"]:
        up("danger", f"у файла двойное расширение ({kind['name']}): это программа, которая притворяется документом или картинкой")
    risky = kind["kind"] in ("program",) or (kind["kind"] == "archive" and level != "safe")
    sd, rd_ = regdom_of(url) if url.startswith("http") else "", regdom_of(ref) if ref.startswith("http") else ""
    if kind["kind"] == "program" and sd and sd not in WL and rd_ and sd != rd_ and rd_ not in WL and level == "safe":
        up("notice", f"файл программы ({kind['name'] or kind['ext']}) скачивается не с того сайта, где вы нажали "
                     f"ссылку ({rd_}), а с постороннего {sd}")
    if url.lower().startswith("http://") and kind["kind"] in ("program", "archive"):
        up("notice" if level == "safe" else level, "файл программы скачивается без шифрования (http://): его могут подменить по дороге")
    return {"level": level, "level_text": LEVEL_TEXT_ALL.get(level, level), "reasons": reasons, "kind": kind,
            "kind_text": link_trace.KIND_TEXT.get(kind["kind"], "файл"), "source": sd, "referrer": rd_, "risky_type": risky,
            "domain": sd, "ms": round((time.perf_counter() - t0) * 1000, 1)}


# ----------------------------------------------------------------- проверки
LOCAL_HOST = re.compile(r"^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)|"
                        r"\.(local|lan|home|internal|localhost)$|^[^.]+$")


FEEDS = PhishFeeds(whitelist=frozenset(WL), hosting=frozenset(HOSTING))
try:                        # нейросеть по содержимому страницы (версия 1.7); откат: удалить models/page_ru_mlp_config.json
    from common.page_model import PageModel  # noqa: E402
    PAGE_NN = PageModel(ROOT / "models" / "page_ru_mlp_config.json")
    try:                    # 18.11.2026: сайты из списка Банка России; откат: удалить models/page_fraud_mlp_config.json
        PAGE_FRAUD = PageModel(ROOT / "models" / "page_fraud_mlp_config.json")
    except Exception:  # noqa: BLE001
        PAGE_FRAUD = None
except Exception as _e:  # noqa: BLE001
    PAGE_NN = PAGE_FRAUD = None
    print(f"[сервис] модель страницы не загружена: {type(_e).__name__}: {_e}", flush=True)
try:                        # пункт 17 (версия 1.12): нейросеть блокировки рекламы; откат: удалить models/ads_cnn_config.json
    from common.ad_model import AdModel  # noqa: E402
    ADS_NN = AdModel(ROOT / "models" / "ads_cnn_config.json")
except Exception as _e:  # noqa: BLE001
    ADS_NN = None
    print(f"[сервис] модель рекламы не загружена: {type(_e).__name__}: {_e}", flush=True)
NN_ONLY = False             # флаг --nn-only: все проверки сайтов в режиме «только нейросеть»
_req = threading.local()    # режим текущего запроса ("nn" — переключатель в окне расширения)
AGE_CHECK = True            # выключается флагом --no-age (без запросов RDAP/WHOIS)


# 19.11.2026 (шаги 74–80): вторая нейросеть адресов url_v6b (дообучена на 70 тыс. настоящих .ru-адресах с путями
# из Common Crawl) — только подтверждает «ОПАСНО» v5c для адресов с путём в зонах .ru/.su/.рф/.online.
# Не подтвердила (p < RU_GATE) — «осторожно» вместо блокировки. Ложные на настоящих .ru-адресах с путями 12,0 → 4,5 %,
# полнота «ОПАСНО» на русском фишинге −0,18 п.п., на свежем и подделках под бренды без изменений.
# Откат: удалить models/url_ru_gate.json (или RU_GATE = 0).
RU_GATE, RU_GATE_SESS = 0.0, None
try:
    _g = json.loads((ROOT / "models" / "url_ru_gate.json").read_text(encoding="utf-8-sig"))
    import onnxruntime as _ort
    RU_GATE = float(_g["threshold"])
    RU_GATE_SESS = _ort.InferenceSession(str(ROOT / "models" / _g["model_file"]), providers=["CPUExecutionProvider"])
except (OSError, ValueError, KeyError):
    pass
except Exception as _e:  # noqa: BLE001
    print(f"[сервис] вторая модель адресов не загружена: {type(_e).__name__}: {_e}", flush=True)


def ru_gate_p(norm: str) -> float:
    from common.url_verdict import encode
    import numpy as _np
    z = RU_GATE_SESS.run(None, {"input_ids": encode([norm])})[0]
    return float(_np.exp(z[0, 1]) / _np.exp(z[0]).sum())


LOGIN_SOFT_CAP = 0.85       # шаг 73: выше этой вероятности страница входа по-прежнему блокируется
LOGIN_PATH = re.compile(r"/(?:log-?in|log-?on|sign-?in|signin|auth\w*|account\w*|cabinet|kabinet|lk|my|profile|user|"
                        r"wp-login|wp-admin|client\w*|personal|session|sso|oauth\w*)(?:[/._?#-]|$)", re.I)


def _up(level):
    """Поднять уровень на одну ступень (внимание -> осторожно -> ОПАСНО)."""
    return {"safe": "notice", "notice": "caution", "caution": "danger"}.get(level, level)


def _age_text(days):
    if days < 31:
        return f"{days} дн."
    if days < 730:
        return f"{days // 30} мес."
    return f"{days // 365} лет"


AGE_WAIT = 3.0              # сколько секунд ждём RDAP/WHOIS, чтобы не задерживать вердикт
_age_jobs = {}


def _age_quick(regdom: str) -> dict:
    """Возраст домена без долгого ожидания: запрос идёт в фоне, ответ попадает в кеш."""
    job = _age_jobs.get(regdom)
    if job is None:
        box = {}
        th = threading.Thread(target=lambda: box.update(domain_age.lookup(regdom)), daemon=True)
        th.start()
        job = _age_jobs[regdom] = (th, box)
        if len(_age_jobs) > 2000:
            for k in list(_age_jobs)[:1000]:
                _age_jobs.pop(k, None)
    th, box = job
    th.join(AGE_WAIT)
    if th.is_alive():
        return {"pending": True}
    return box or {"days": None}


def nn_only() -> bool:
    """Режим «только нейросеть» (пункт 5 плана): флаг --nn-only или переключатель в окне расширения."""
    return NN_ONLY or getattr(_req, "mode", "") == "nn"


def _page_explain(r: dict, checks: dict, pf: dict, url: str, pp: float):
    """Какие признаки страницы подняли оценку нейросети (common/page_explain.py), только при p >= 0,5."""
    if pp < 0.5:
        return
    try:
        from common import page_explain
        ex = page_explain.explain(PAGE_NN, pf, url)
    except Exception as e:  # объяснение не должно ломать проверку
        print(f"[сервис] объяснение страницы: {type(e).__name__}: {e}", flush=True)
        return
    if ex:
        r["page_explain"] = [{"what": n, "weight": w} for n, w in ex]
        checks["pagenn"]["text"] += ". Больше всего повлияли: " + "; ".join(n for n, _ in ex)


def check_url_nn(url: str, page: dict, t0: float) -> dict:
    """Решают только нейросети: адрес (порог ОПАСНО и серая зона) и страница (только «осторожно»).
    Списки OpenPhish/PhishTank, белый список, личные отметки и правила не используются."""
    from common.url_verdict import THR, THR_STRICT, model_proba
    checks = {"mode": {"state": "ok", "text": "режим «только нейросеть»: без списков, белого списка и правил"}}
    host = host_of(normalize_url(url))
    if LOCAL_HOST.search(host):
        checks["model"] = {"state": "skip", "text": "локальная сеть, не проверяется"}
        return _finish({"level": "safe", "p": 0.0, "mode": "nn", "why": "адрес в локальной сети, не проверяется"},
                       url, checks, t0)
    p = float(model_proba([normalize_url(url)])[0])
    if p >= THR:
        level, why = "danger", "нейросеть по адресу: " + ("очень похоже на фишинг" if p >= THR_STRICT else "вероятно фишинг")
    elif p >= GREY:
        level, why = "caution", "нейросеть по адресу: адрес похож на подозрительный (серая зона)"
    else:
        level, why = "safe", "нейросеть по адресу не нашла признаков фишинга"
    checks["model"] = {"state": "bad" if level == "danger" else "warn" if level == "caution" else "ok",
                       "text": f"вероятность фишинга {p * 100:.1f} %"}
    r = {"level": level, "p": p, "why": why, "mode": "nn"}
    pf = page.get("pf") if isinstance(page, dict) else None
    if PAGE_NN is not None and isinstance(pf, dict) and pf.get("f"):
        pp = PAGE_NN.predict(pf, url)
        r["page_p"] = round(pp, 4)
        hit = pp >= PAGE_NN.thr["fpr1pct"]
        checks["pagenn"] = {"state": "warn" if hit else "ok", "text": f"оценка страницы {pp * 100:.0f} %"}
        _page_explain(r, checks, pf, url, pp)
        if hit and level == "safe":
            r.update(level="caution", source="page",
                     why="нейросеть по содержимому страницы считает её похожей на фишинговую")
    return _finish(r, url, checks, t0)


def check_url(data: dict) -> dict:
    url = str(data.get("url", ""))[:2000]
    if url.lower().startswith("blob:"):         # blob:https://site/... — проверяем сам сайт
        url = url[5:]
    t0 = time.perf_counter()
    if nn_only():
        return check_url_nn(url, data.get("page") or {}, t0)
    norm = normalize_url(url)
    host = host_of(norm)
    regdom = regdom_of(url)
    page = data.get("page") or {}
    has_cred = bool(page.get("has_password") or page.get("has_card"))
    checks = {}

    if LOCAL_HOST.search(host):
        # роутер, NAS, локальный сервер разработки: модель обучена на интернет-адресах
        r = {"level": "safe", "p": 0.0, "why": "адрес в локальной сети, не проверяется"}
        checks["model"] = {"state": "skip", "text": "локальная сеть, не проверяется"}
        return _finish(r, url, checks, t0)

    # 0) личные списки пользователя (кнопки «Это ошибка» и «Это фишинг»)
    mine = user_lists.lookup(url)
    if mine == "trusted":
        r = {"level": "safe", "p": 0.0, "source": "user", "user_mark": "safe",
             "why": "вы отметили этот сайт как доверенный"}
        checks["user"] = {"state": "ok", "text": "сайт в вашем списке доверенных"}
        return _finish(r, url, checks, t0)
    if mine == "blocked":
        r = {"level": "danger", "p": 1.0, "source": "user", "user_mark": "phish",
             "why": "вы отметили этот сайт как фишинговый"}
        checks["user"] = {"state": "bad", "text": "сайт в вашем списке опасных"}
        return _finish(r, url, checks, t0)

    # 1) списки известного фишинга
    hit = FEEDS.match(url)
    if hit:
        name = {"openphish": "OpenPhish", "phishtank": "PhishTank"}[hit["source"]]
        r = {"level": "danger", "p": 1.0, "source": "list",
             "why": f"{hit['how']} есть в списке известного фишинга {name}"}
        checks["list"] = {"state": "bad", "text": f"найден в {name}"}
        checks["model"] = {"state": "skip", "text": "не понадобилась"}
        return _finish(r, url, checks, t0)
    st = FEEDS.status()
    checks["list"] = {"state": "ok" if st["urls"] else "skip",
                      "text": f"нет в списках ({st['urls']:,} адресов)".replace(",", " ")
                      if st["urls"] else "списки не загружены: нажмите «Обновить списки»"}

    # 2) белый список + нейросеть по адресу + правило брендов
    r = verdict(url)
    # 2в) 19.11.2026 (шаг 73): страница входа на незнакомом домене, где «ОПАСНО» держится только на нейросети
    # адреса и вероятность ниже 0,85, — «осторожно» вместо блокировки (ложные на страницах входа 5,1 → 3,5 %,
    # полнота «ОПАСНО» на свежем и русском фишинге −0,2 п.п.). Признаки страницы ниже могут вернуть «ОПАСНО».
    if (r["level"] == "danger" and set(r) == {"level", "p", "why"} and r["p"] < LOGIN_SOFT_CAP
            and LOGIN_PATH.search(urlsplit(norm if "://" in norm else "http://" + norm).path or "")):
        r.update(level="caution", login_soft=True,
                 why="вероятно фишинг, но это страница входа на незнакомом сайте и решает только нейросеть по адресу: "
                     "не вводите пароль, пока не убедитесь, что это настоящий сайт")
    # 2г) 19.11.2026: российский адрес с путём — «ОПАСНО» только если вторая модель (url_v6b) подтверждает
    if RU_GATE_SESS is not None and r["level"] == "danger" and set(r) == {"level", "p", "why"}:
        sp = urlsplit(norm if "://" in norm else "http://" + norm)
        if (sp.hostname or "").endswith((".ru", ".su", ".xn--p1ai", ".online")) and sp.path.strip("/"):
            p2 = ru_gate_p(norm)
            if p2 < RU_GATE:
                r.update(level="caution", ru_gate=round(p2, 4),
                         why="адрес похож на подозрительный, но вторая нейросеть, обученная на настоящих российских сайтах, "
                             "в этом не уверена: не вводите пароль и данные карты, пока не убедитесь, что сайт настоящий")
    # 2а) версия 1.10, пункт 11: страница «Разрешить доступ» (OAuth) — какие права просит приложение
    try:
        oa = oauth_check.analyze(url, url_verdict=verdict, whitelist=WL)
    except Exception as e:  # noqa: BLE001
        print(f"[сервис] разбор OAuth: {type(e).__name__}: {e}", flush=True)
        oa = None
    if oa:
        r["oauth"] = oa
        checks["oauth"] = {"state": "bad" if oa["level"] == "caution" else "warn" if oa["worst"] == "high" else "ok",
                           "text": " ".join(oa["lines"]) or f"страница выдачи доступа {oa['provider']}, права не указаны"}
        if LEVEL_ORDER.index(oa["level"]) > LEVEL_ORDER.index(r["level"]):
            r.update(level=oa["level"], source="oauth", why=oa["lines"][0])
    whitelisted = regdom in WL and host not in HOSTING
    # 2б) версия 1.10, пункт 13: адрес из похожих букв другого алфавита (punycode)
    idn = None if whitelisted else idn_check.check(host, regdom, IDN_WL)
    if idn:
        r["idn"] = idn
        checks["brand"] = {"state": "bad" if idn["level"] == "danger" else "warn", "text": idn["why"]}
        if LEVEL_ORDER.index(idn["level"]) > LEVEL_ORDER.index(r["level"]):
            r.update(level=idn["level"], why=idn["why"], source="idn")
    if whitelisted:
        checks["model"] = {"state": "ok", "text": "популярный сайт из белого списка"}
        return _finish(r, url, checks, t0)
    p = float(r["p"])
    checks["model"] = {"state": "bad" if r["level"] == "danger" else "warn" if p >= 0.9 else "ok",
                       "text": f"вероятность фишинга {p * 100:.1f} %"}
    if p >= GREY:
        # подробное объяснение: какие части адреса подняли подозрение (common/explain.py)
        try:
            ex = explain.explain(url)
            if ex:
                r["explain"] = ex
                checks["model"]["text"] += ". " + ex["summary"]
        except Exception as e:  # объяснение не должно ломать проверку
            print(f"[сервис] объяснение не построено: {type(e).__name__}: {e}", flush=True)
    if r.get("brand"):
        checks["brand"] = {"state": "warn", "text": f"в адресе {r['brand']}, но домен не официальный"}
    base = r["level"]
    level, why = base, [r["why"]]

    # 3) содержимое страницы: форма с паролем/картой, поведение скриптов, поддельные элементы
    pa = page_rules.analyze(page, regdom, WL)
    if r.get("cloud") and has_cred and host not in ("dropbox.com", "icloud.com", "mega.nz"):
        # Google Формы, документы и т.п. не должны спрашивать пароль: их собственный вход на другом адресе
        pa["strong"].append("страница на облачном сервисе просит пароль или данные карты")
    beh = page_rules.analyze_behavior(page)
    pa["strong"] += beh["strong"]
    pa["weak"] += beh["weak"]
    # 3а) версия 1.10, пункт 9: формы входа и оплаты — что просят, куда уходит, скрытые поля, «Войти через …»
    try:
        fa = form_check.analyze(page, regdom, WL, url_verdict=verdict)
    except Exception as e:  # noqa: BLE001  проверка форм не должна ломать проверку сайта
        print(f"[сервис] проверка форм: {type(e).__name__}: {e}", flush=True)
        fa = {"strong": [], "weak": [], "summary": None, "codes": []}
    pa["strong"] += fa["strong"]
    pa["weak"] += fa["weak"]
    if fa["summary"]:
        r["form"] = {**fa["summary"], "codes": fa["codes"]}
        checks["form"] = {"state": "bad" if fa["strong"] else "warn" if fa["weak"] else "ok",
                          "text": "; ".join([form_check.describe(fa["summary"])] + fa["strong"] + fa["weak"])}
    elif fa["strong"] or fa["weak"]:
        checks["form"] = {"state": "bad" if fa["strong"] else "warn", "text": "; ".join(fa["strong"] + fa["weak"])}
    # 3в) версия 1.11, пункт 14: цепочка перенаправлений, которой открылась вкладка (background.js)
    chain = [str(u)[:1000] for u in (page.get("redirects") or [])[:12]] if isinstance(page, dict) else []
    if chain and regdom_of(chain[0]) != regdom or len(chain) >= 2:
        cr = link_trace.chain_rules(chain + [url])
        # промежуточный адрес «ОПАСНО» или из списков — сильный признак; «осторожно» — только пояснение:
        # рекламные и партнёрские переадресации часто выглядят для нейросети подозрительно
        bad, grey = [], []
        for u in chain:
            if regdom_of(u) == regdom or regdom_of(u) in WL or link_expand._is_shortener(u):   # по сокращателю модель не судит
                continue
            h = FEEDS.match(u)
            v = verdict(u) if not h else {"level": "danger"}
            if v["level"] == "danger":
                bad.append(regdom_of(u))
            elif v["level"] == "caution":
                grey.append(regdom_of(u))
        if bad:
            pa["strong"].append(f"по дороге сюда вкладка прошла через {bad[0]}, а этот адрес похож на фишинговый "
                                f"или есть в списках: конечный сайт мог быть подставлен, чтобы скрыть настоящий адрес")
        elif grey:
            pa["weak"].append(f"по дороге сюда вкладка прошла через подозрительный адрес {grey[0]}")
        pa["weak"] += cr["notes"]
        extra = cr["notes"] + ([f"промежуточный адрес {bad[0]} похож на фишинговый"] if bad else
                               [f"промежуточный адрес {grey[0]} выглядит подозрительно"] if grey else [])
        checks["redirects"] = {"state": "bad" if bad else "warn" if extra else "ok",
                               "text": f"перенаправлений: {len(chain)} ({' → '.join(cr['domains'][:6])})"
                                       + (". " + "; ".join(extra) if extra else "")}
        r["redirects"] = {"chain": chain + [url], "domains": cr["domains"], "bad": bad}
    instant = "clickfix" in beh["codes"]        # явная атака: блокируем сразу
    if page:
        if pa["strong"] or pa["weak"]:
            checks["page"] = {"state": "bad" if pa["strong"] else "ok",
                              "text": "; ".join(pa["strong"] + pa["weak"])}
        else:
            checks["page"] = {"state": "ok", "text": "форма входа без подозрительных признаков"
                              if has_cred else "нет полей для пароля и карты, скрипты ведут себя обычно"}

    # 3б) нейросеть по содержимому страницы (с версии 1.7, models/page_ru_mlp.onnx): только уровень «осторожно»
    nn_hit = False
    pf = page.get("pf") if isinstance(page, dict) else None
    if PAGE_NN is not None and isinstance(pf, dict) and pf.get("f"):
        try:
            pp = PAGE_NN.predict(pf, url)
            r["page_p"] = round(pp, 4)
            nn_hit = pp >= PAGE_NN.thr["fpr1pct"]
            checks["pagenn"] = {"state": "warn" if nn_hit else "ok",
                                "text": f"страница похожа на фишинговую (оценка {pp * 100:.0f} %)" if nn_hit
                                else f"содержимое страницы выглядит обычно (оценка {pp * 100:.0f} %)"}
            _page_explain(r, checks, pf, url, pp)
        except Exception as e:  # нейросеть страницы не должна ломать проверку
            print(f"[сервис] модель страницы: {type(e).__name__}: {e}", flush=True)
    # 3г) 18.11.2026: нейросеть «мошеннический сайт» (обучена на сайтах из списка Банка России, шаг 66) — «внимание»
    fraud_hit = False
    if PAGE_FRAUD is not None and isinstance(pf, dict) and pf.get("f"):
        try:
            pfr = PAGE_FRAUD.predict(pf, url)
            r["fraud_p"] = round(pfr, 4)
            fraud_hit = pfr >= PAGE_FRAUD.thr["fpr1pct"]
            checks["pagefraud"] = {"state": "warn" if fraud_hit else "ok",
                                   "text": "страница похожа на сайты из списка Банка России (финансовые пирамиды, нелегальные "
                                           "брокеры и кредиторы)" if fraud_hit else "на сайты из списка Банка России не похожа"}
        except Exception as e:  # noqa: BLE001
            print(f"[сервис] модель мошенничества: {type(e).__name__}: {e}", flush=True)

    # 4) возраст домена: только серая зона или подозрительная форма
    young = False
    # запрос в интернет (RDAP/WHOIS, только имя домена) — лишь при уже найденном признаке риска (≥ «внимание»),
    # ответ кешируется на диске (data/feeds/domain_age_cache.json); переключатель в окне расширения (1.14)
    if AGE_CHECK and getattr(_req, "age", True) and level != "danger" and (level in ("notice", "caution") or pa["strong"]):
        age = _age_quick(regdom)
        if age.get("pending"):
            checks["age"] = {"state": "skip", "text": "дата регистрации ещё запрашивается, проверьте снова"}
            r["age_pending"] = True        # расширение не кеширует такой ответ и спросит ещё раз
        elif age.get("days") is not None:
            young = age["days"] < domain_age.YOUNG_DAYS
            checks["age"] = {"state": "warn" if young else "ok",
                             "text": f"домен зарегистрирован {age['created']} ({_age_text(age['days'])})"}
            r["domain_age_days"] = age["days"]
        else:
            checks["age"] = {"state": "skip", "text": "дату регистрации узнать не удалось"}
    elif level == "danger":
        checks["age"] = {"state": "skip", "text": "не понадобился: адрес уже признан опасным"}
    else:
        checks["age"] = {"state": "skip", "text": "проверяется только для подозрительных адресов"}

    # итоговый уровень
    if level == "notice" and has_cred:          # прежнее правило: бренд в адресе + поле пароля/карты
        level = "caution"
        why.append("на странице есть поле для пароля или карты")
    if young and level in ("notice", "caution"):
        level = _up(level)
        why.append(f"домену всего {r['domain_age_days']} дн.")
    if pa["strong"]:
        target = "danger" if len(pa["strong"]) >= 2 or young or instant else "caution"
        if LEVEL_ORDER.index(target) > LEVEL_ORDER.index(level):
            level = target
        why = ([] if base == "safe" else why) + pa["strong"] + pa["weak"]
        if base != "danger":
            r["source"] = "page"
    if nn_hit and level in ("safe", "notice"):
        level = "caution"
        why = ([] if base == "safe" else why) + ["нейросеть по содержимому страницы считает её похожей на фишинговую"]
        r["source"] = "page"
    # версия 1.11, пункты 15–16: всплывающие окна, pop-under, скрытые проигрыватели — «внимание»
    notice_beh = beh.get("notice") or []
    if fraud_hit:
        notice_beh = notice_beh + ["нейросеть по содержимому считает сайт похожим на финансовую пирамиду, нелегального "
                                   "брокера или кредитора из списка Банка России: не переводите сюда деньги и не вносите "
                                   "«инвестиции», проверьте организацию на cbr.ru"]
    if notice_beh:
        checks.setdefault("page", {"state": "ok", "text": ""})
        checks["page"]["state"] = "bad" if checks["page"]["state"] == "bad" else "warn"
        checks["page"]["text"] = "; ".join(x for x in [checks["page"]["text"]] + notice_beh if x)
        r["page_notice"] = notice_beh
        if level == "safe":
            level = "notice"
            why = notice_beh[:]
            r["source"] = "page"
    # 19.11: смягчение (страница входа / вторая модель) отменено признаками страницы — убрать пояснение про смягчение
    if level == "danger" and (r.get("login_soft") or "ru_gate" in r):
        why = ["адрес похож на фишинговый"] + [w for w in why if not w.startswith(("вероятно фишинг, но это страница входа",
                                                                                 "адрес похож на подозрительный, но вторая"))]
    r["_strong"] = len(pa["strong"])
    if level != base or pa["strong"] or nn_hit or notice_beh:
        r["level"] = level
        r["why"] = ". ".join(why)
    return _finish(r, url, checks, t0)


CHECK_TITLES = {"mode": "Режим", "user": "Ваши отметки", "list": "Списки фишинга", "model": "Нейросеть по адресу",
                "oauth": "Права приложения", "brand": "Бренды",
                "redirects": "Перенаправления", "page": "Содержимое страницы", "form": "Форма ввода", "pagenn": "Нейросеть по странице",
                "pagefraud": "Нейросеть «мошеннический сайт»", "age": "Возраст домена"}


LEVEL_RISK = {"safe": 0, "notice": 30, "spam": 30, "caution": 55, "danger": 85}


def site_risk_parts(r: dict, checks: dict) -> list:
    """Составляющие единой оценки риска для сайта (common/risk.py)."""
    from common.url_verdict import THR, THR_STRICT
    parts = []
    if r.get("source") == "list":
        parts.append({"id": "list", "title": "Списки фишинга", "risk": 100})
    if r.get("user_mark"):
        parts.append({"id": "user", "title": "Ваши отметки", "risk": 100 if r["user_mark"] == "phish" else 0})
    parts.append({"id": "model", "title": "Нейросеть по адресу", "risk": risk.anchor(r["p"], GREY, THR, THR_STRICT)})
    if "page_p" in r and PAGE_NN is not None:
        parts.append({"id": "pagenn", "title": "Нейросеть по странице",
                      "risk": min(69, risk.anchor(r["page_p"], PAGE_NN.thr["fpr1pct"], 1.0))})
    if r.get("proxy"):
        parts.append({"id": "brand", "title": "Прокси на хостинге", "risk": 75 if r["level"] == "danger" else 50})
    elif r.get("idn"):
        parts.append({"id": "brand", "title": "Похожие буквы в адресе", "risk": 85 if r["idn"]["level"] == "danger" else 50})
    elif r.get("typosquat") or r.get("brand"):
        parts.append({"id": "brand", "title": "Бренды", "risk": 50 if r.get("typosquat") or "домен похож" in
                      str(r.get("why", "")) else 30})
    oa = r.get("oauth")
    if oa and oa.get("level") in ("notice", "caution"):
        parts.append({"id": "oauth", "title": "Права приложения", "risk": 55 if oa["level"] == "caution" else 35})
    n_strong = int(r.pop("_strong", 0))
    if n_strong:
        parts.append({"id": "page", "title": "Содержимое страницы", "risk": 55})
        parts += [{"id": "page", "title": "Содержимое страницы", "risk": 45}] * (n_strong - 1)
    if checks.get("age", {}).get("state") == "warn":
        parts.append({"id": "age", "title": "Возраст домена", "risk": 45})
    return parts


def _finish(r, url, checks, t0):
    r["p"] = round(float(r["p"]), 4)
    risk.attach(r, site_risk_parts(r, checks))
    r["level_text"] = LEVEL_TEXT_ALL[r["level"]]
    r["domain"] = regdom_of(url)
    r["checks"] = [{"id": k, "title": CHECK_TITLES[k], **checks[k]} for k in CHECK_TITLES if k in checks]
    r["ms"] = round((time.perf_counter() - t0) * 1000, 1)
    return r


def check_email(data: dict, model: EmailModel) -> dict:
    t0 = time.perf_counter()
    subject = str(data.get("subject", ""))[:500]
    body = str(data.get("body", ""))[:20000]
    links = data.get("links") or []

    # 0) отправитель: SPF/DKIM/DMARC, имя vs адрес, Reply-To, вложения (common/sender_check.py)
    try:
        snd = sender_check.analyze({"headers": str(data.get("headers", ""))[:64000],
                                    "sender": str(data.get("sender", ""))[:300],
                                    "sender_name": str(data.get("sender_name", ""))[:200],
                                    "reply_to": data.get("reply_to") or [],
                                    "attachments": [str(x)[:200] for x in (data.get("attachments") or [])[:30]]})
    except Exception as e:      # проверка отправителя не должна ломать проверку письма
        print(f"[сервис] проверка отправителя: {type(e).__name__}: {e}", flush=True)
        snd = {"level": "safe", "signals": [], "strong": 0, "medium": 0, "verified": False, "domain": "",
               "from": "", "auth": {}, "auth_summary": "не проверен", "headers_used": False}
    # 1) ссылки в письме: проверяем каждую уникальную моделью сайтов
    seen, link_res = set(), []
    for l in links:
        href = str(l.get("href", "") if isinstance(l, dict) else l)
        if not href.lower().startswith(("http://", "https://")):
            continue
        key = unwrap_redirect(href)
        if key in seen:
            continue
        seen.add(key)
        link_res.append(check_link(href, l.get("text", "") if isinstance(l, dict) else "", snd))
        if len(link_res) >= MAX_LINKS:
            break
    bad_links = [l for l in link_res if l["level"] != "safe"]
    links_level = max_level("safe", *[l["level"] for l in link_res])

    # 2) текст письма: XLM-RoBERTa
    probs, text_level, reasons = None, "safe", []
    if model.ready:
        probs = model.predict(clean_email_text(subject + " \n " + body))
        if probs["phishing"] >= EMAIL_THR["phish_danger"]:
            text_level = "danger"; reasons.append("текст письма очень похож на фишинговый")
        elif probs["phishing"] >= EMAIL_THR["phish_caution"]:
            text_level = "caution"; reasons.append("в тексте письма есть признаки фишинга")
        elif probs["spam"] >= EMAIL_THR["spam"]:
            text_level = "spam"; reasons.append("похоже на спам или рекламную рассылку")

    for l in bad_links[:3]:
        reasons.append(f"ссылка {l['url'][:80]}: {l['why']}")

    reasons += [s["text"] for s in snd["signals"] if s["strength"] != "weak"]
    level, note = sender_check.combine(text_level, links_level, snd,
                                       probs["phishing"] if probs else 0.0, EMAIL_THR["phish_danger"])
    if note:
        reasons.insert(0, note)
    if level == "safe":
        reasons.append("признаков фишинга и спама не найдено")
    parts = []
    if probs:
        parts.append({"id": "text", "title": "Нейросеть по тексту письма",
                      "risk": risk.anchor(probs["phishing"], EMAIL_THR["phish_caution"], EMAIL_THR["phish_danger"], 0.95)})
        if probs["spam"] >= EMAIL_THR["spam"]:
            parts.append({"id": "spam", "title": "Спам", "risk": 25 + 14 * probs["spam"]})
    if link_res:
        parts.append({"id": "links", "title": "Ссылки в письме", "risk": max(l.get("risk", 0) for l in link_res)})
    parts.append({"id": "sender", "title": "Отправитель", "risk": LEVEL_RISK.get(snd["level"], 0)})
    out = {
        "level": level, "level_text": LEVEL_TEXT_ALL[level],
        "probs": {k: round(v, 4) for k, v in probs.items()} if probs else None,
        "text_level": text_level, "links_level": links_level, "sender_level": snd["level"],
        "sender": {k: snd[k] for k in ("from", "domain", "auth", "auth_summary", "verified", "headers_used",
                                       "signals")},
        "links_checked": len(link_res), "bad_links": bad_links[:10],
        "reasons": reasons, "model_ready": model.ready,
        "ms": round((time.perf_counter() - t0) * 1000, 1),
    }
    # почтовый сторож (1.14): в какую из 4 папок легло бы это письмо и почему — для плашки в Gmail
    try:
        out["mail_folder"] = mail_folder_of(data, subject, body, snd)
    except Exception as e:
        print(f"[почта] папка для плашки: {type(e).__name__}: {e}", flush=True)
    return risk.attach(out, parts)


def mail_folder_of(data: dict, subject: str, body: str, snd: dict):
    if MAIL is None:
        return None
    hraw = str(data.get("headers", ""))[:64000]
    m = mail_rules.parse_raw((hraw.replace("\r\n", "\n").split("\n\n")[0] + "\n\n").encode("utf-8", "replace")) \
        if hraw else {}
    m.update({"from_addr": snd.get("from") or str(data.get("sender", "")).lower(),
              "from_name": str(data.get("sender_name", ""))[:200], "subject": subject, "body": body[:8000],
              "headers_raw": hraw, "attachments": [str(x)[:200] for x in (data.get("attachments") or [])[:30]],
              "n_links": len(data.get("links") or []),
              "links": [str(l.get("href", "") if isinstance(l, dict) else l)[:2000] for l in (data.get("links") or [])[:60]]})
    m.setdefault("reply_to", data.get("reply_to") or [])
    contacts = set(mail_watch._read_json(mail_watch.CONTACTS, {}).get("contacts", []))
    MAIL.model.load_async()
    d = mail_watch.classify(m, MAIL.model, contacts, MAIL.settings.get("address", ""))
    return {"folder": d["folder"], "folder_text": mail_rules.FOLDER_RU.get(d["folder"], "без папки"),
            "conf": d["conf"], "reason": d["reason"], "model": MAIL.model.ready}


MAIL_MIN_DECISIONS = 30
_mail_retrain = {"proc": None, "started": None}


def mail_retrain(action: str) -> dict:
    """Как дообучение модели адресов: кнопка появляется от 30 решений, новая модель ставится только если прошла
    защиту от порчи (scripts/82), прежняя возвращается одной кнопкой."""
    import subprocess
    res_f = ROOT / "results" / "mail_feedback_user.json"
    p = _mail_retrain["proc"]
    running = p is not None and p.poll() is None
    fb = mail_watch.feedback_count()
    active = mail_watch._read_json(mail_watch.ACTIVE_FILE, {})
    st = {**fb, "min": MAIL_MIN_DECISIONS, "running": running, "started": _mail_retrain["started"],
          "model": Path(str(mail_watch.MODEL_DIR)).parent.name, "has_previous": bool(active.get("previous"))}
    if p is not None and not running and p.returncode:
        st["error"] = "дообучение завершилось с ошибкой, см. logs\\mail_retrain.log"
    if res_f.exists() and not running:
        r = json.loads(res_f.read_text(encoding="utf-8"))
        st["last"] = {k: r.get(k) for k in ("name", "decisions", "passes", "finished", "before", "after", "error", "simulate")}
        st["last"]["applied"] = bool(r.get("model_dir")) and str(mail_watch.MODEL_DIR) == r.get("model_dir")
    if action == "status":
        return st
    if action == "start":
        if running:
            return {**st, "error": "дообучение уже идёт"}
        if fb["decisions"] < MAIL_MIN_DECISIONS:
            return {**st, "error": f"нужно не меньше {MAIL_MIN_DECISIONS} решений, сейчас {fb['decisions']}"}
        res_f.unlink(missing_ok=True)
        log = (ROOT / "logs" / "mail_retrain.log").open("w", encoding="utf-8")
        _mail_retrain["proc"] = subprocess.Popen([sys.executable, "-u", str(ROOT / "scripts" / "82_mail_feedback_finetune.py")],
                                                 cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT,
                                                 env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
        _mail_retrain["started"] = time.strftime("%Y-%m-%d %H:%M")
        return mail_retrain("status")
    if action == "apply":
        last = st.get("last") or {}
        if not last.get("passes") or last.get("simulate"):
            return {**st, "error": "новая модель не прошла проверку (или это проверка без ваших решений) — ставить нельзя"}
        r = json.loads(res_f.read_text(encoding="utf-8"))
        mail_watch._write_json(mail_watch.ACTIVE_FILE, {"dir": r["model_dir"], "previous": str(mail_watch.MODEL_DIR),
                                                        "time": time.strftime("%Y-%m-%d %H:%M")})
        _swap_mail_model(r["model_dir"])
        return {**mail_retrain("status"), "done": "новая модель почты поставлена"}
    if action == "rollback":
        prev = active.get("previous")
        if not prev:
            return {**st, "error": "нет сохранённой прежней модели"}
        if Path(prev) == ROOT / "models" / "mail4_xlmr" / "final":
            mail_watch.ACTIVE_FILE.unlink(missing_ok=True)
        else:
            mail_watch._write_json(mail_watch.ACTIVE_FILE, {"dir": prev, "previous": None})
        _swap_mail_model(prev)
        return {**mail_retrain("status"), "done": "возвращена прежняя модель почты"}
    return {**st, "error": "неизвестное действие"}


def _swap_mail_model(model_dir: str):
    mail_watch.MODEL_DIR = Path(model_dir)
    MAIL.model = mail_watch.MailModel(Path(model_dir))
    MAIL.model.load_async()
    print(f"[почта] модель почты: {model_dir}", flush=True)


def mail_api(path: str, data: dict) -> dict:
    """/mail/* — почтовый сторож. Пароль приложения принимается только в /mail/connect и сразу
    уходит в диспетчер учётных данных Windows; в ответах и логах его нет."""
    act = path.rsplit("/", 1)[-1]
    if act == "status":
        return MAIL.public_status()
    if act == "connect":
        if data.get("disconnect"):
            return MAIL.disconnect()
        return MAIL.connect(str(data.get("address", ""))[:200], str(data.get("password", ""))[:200],
                            str(data.get("provider", "gmail")))
    if act == "review":              # 1.18: «Требуют решения» — письма с меткой «Проверить»
        return MAIL.review_list(min(100, int(data.get("limit", 50) or 50)))
    if act == "assign":              # 1.18: разложить выбранные письма; remember — правило для отправителя
        return MAIL.assign(data.get("items") or [], bool(data.get("remember", True)))
    if act == "retrain":             # 1.18: дообучение на ваших решениях (status / start / apply / rollback)
        return mail_retrain(str(data.get("action", "status")))
    if act == "backfill":            # 1.17: «Разобрать всю почту» (inbox | all), в фоне, с прогрессом в /mail/status
        return MAIL.backfill_start(str(data.get("scope", "inbox")))
    if act == "oauth_start":         # 1.16.1: вход через Google (окно согласия откроется в браузере)
        return MAIL.oauth_start()
    if act == "settings":
        return MAIL.update_settings({k: data[k] for k in ("mode", "cleanup", "cleanup_days") if k in data})
    if act == "rules":
        a = str(data.get("action", "list"))
        try:
            if a == "add":
                mail_rules.add_rule(str(data.get("match", "")), str(data.get("folder", "")), "user")
            elif a == "del":
                mail_rules.del_rule(str(data.get("match", "")))
        except ValueError as e:
            return {"ok": False, "error": f"неверное значение: {e}", "rules": mail_rules.load_rules()["rules"]}
        return {"ok": True, "rules": mail_rules.load_rules()["rules"]}
    if act == "recent":
        return {"items": mail_watch.read_log(min(200, int(data.get("n", 50) or 50))), "today": mail_watch.today_summary()}
    if act == "run_now":
        if not MAIL.settings.get("connected"):
            return {"ok": False, "error": "почта не подключена"}
        threading.Thread(target=MAIL.run_once, daemon=True).start()
        return {"ok": True, "started": True, **MAIL.public_status()}
    raise KeyError(path)


# ----------------------------------------------------------------- дообучение по кнопке (версия 1.8)
# Кнопка «Дообучить» в окне расширения запускает scripts/49_feedback_finetune.py на отметках
# «Это ошибка» / «Это фишинг» (data/user/feedback.csv). Новая модель ставится только второй кнопкой
# «Поставить» и только если прошла защиту от порчи на прежних тестах; прежний конфиг сохраняется.
MIN_MARKS = 30
FB_NAME, FB_OUT = "url_fb_user", "feedback_user.json"      # имя модели: url_fb_user_<дата_время>
_retrain = {"proc": None, "started": None}


def marks_count() -> dict:
    import csv as _csv
    last = {}
    try:
        with user_lists.FEEDBACK.open(encoding="utf-8") as f:
            for row in _csv.DictReader(f):
                last[row.get("host") or row.get("url")] = row.get("user_label")
    except OSError:
        pass
    vals = list(last.values())
    return {"safe": vals.count("safe"), "phish": vals.count("phish"), "marks": vals.count("safe") + vals.count("phish")}


def retrain_status() -> dict:
    p = _retrain["proc"]
    running = p is not None and p.poll() is None
    out = {**marks_count(), "min_marks": MIN_MARKS, "running": running, "started": _retrain["started"],
           "model": json.loads((ROOT / "models" / "url_v2_extension_config.json").read_text(encoding="utf-8"))["model_file"]}
    if p is not None and not running and p.returncode:
        out["error"] = f"дообучение завершилось с ошибкой (код {p.returncode}), см. logs/retrain.log"
    f = ROOT / "results" / FB_OUT
    if f.exists() and not running:
        r = json.loads(f.read_text(encoding="utf-8"))
        t = r["tests"]
        out["last"] = {"marks": r["marks"], "passes": r["passes_regression_gate"], "finished": r.get("finished"),
                       "fixed": round(r["marked_fixed"]["after"] * 100, 1),
                       "fpr_before": round(max(v["before"] for k, v in t.items() if "ложные" in k) * 100, 2),
                       "fpr_after": round(max(v["after"] for k, v in t.items() if "ложные" in k) * 100, 2),
                       "recall_before": round(t["полнота: fresh4"]["before"] * 100, 1),
                       "recall_after": round(t["полнота: fresh4"]["after"] * 100, 1),
                       "applied": out["model"] == r.get("name", "") + ".onnx"}
    return out


def retrain_start() -> dict:
    import subprocess
    st = retrain_status()
    if st["running"]:
        return {**st, "error": "дообучение уже идёт"}
    if st["marks"] < MIN_MARKS:
        return {**st, "error": f"нужно не меньше {MIN_MARKS} отметок, сейчас {st['marks']}"}
    (ROOT / "results" / FB_OUT).unlink(missing_ok=True)
    log = (ROOT / "logs" / "retrain.log").open("w", encoding="utf-8")
    _retrain["proc"] = subprocess.Popen([sys.executable, "-u", str(ROOT / "scripts" / "49_feedback_finetune.py"),
                                         "--name", f"{FB_NAME}_{time.strftime('%Y%m%d_%H%M')}", "--out", FB_OUT, "--epochs", "2", "--lr", "5e-5", "--w", "2"],
                                        cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT,
                                        env={**__import__("os").environ, "PYTHONIOENCODING": "utf-8"})
    _retrain["started"] = time.strftime("%Y-%m-%d %H:%M")
    print("[сервис] дообучение на отметках запущено", flush=True)
    return retrain_status()


def _reload_url_model():
    """Перечитать конфиг модели адресов без перезапуска сервиса."""
    global GREY
    import onnxruntime as ort
    from common import url_verdict as V
    V.CFG = json.loads((ROOT / "models" / "url_v2_extension_config.json").read_text(encoding="utf-8"))
    V.MCFG = json.loads((ROOT / "models" / V.CFG["model_config"]).read_text(encoding="utf-8"))
    V.SESS = ort.InferenceSession(str(ROOT / "models" / V.CFG["model_file"]), providers=["CPUExecutionProvider"])
    V.IN = {i.name for i in V.SESS.get_inputs()}
    V.THR, V.THR_STRICT = V.CFG["threshold"], V.CFG["threshold_strict"]
    V.GREY = GREY = V.CFG.get("threshold_grey", 0.9)
    explain.uv = V


def retrain_apply(rollback=False) -> dict:
    import glob
    import shutil
    cfgp = ROOT / "models" / "url_v2_extension_config.json"
    if rollback:
        backs = sorted(glob.glob(str(ROOT / "models" / "url_v2_extension_config.before_fb_*.json")))
        if not backs:
            return {**retrain_status(), "error": "нет сохранённой прежней модели"}
        shutil.copy(backs[-1], cfgp)
        _reload_url_model()
        print("[сервис] модель адресов возвращена к прежней", flush=True)
        return {**retrain_status(), "done": "возвращена прежняя модель"}
    st = retrain_status()
    if not st.get("last") or not st["last"]["passes"]:
        return {**st, "error": "новая модель не прошла проверку на прежних тестах, ставить её нельзя"}
    r = json.loads((ROOT / "results" / FB_OUT).read_text(encoding="utf-8"))
    if r.get("simulate"):
        return {**st, "error": "это модель по имитации, а не по вашим отметкам"}
    shutil.copy(cfgp, cfgp.with_name(f"url_v2_extension_config.before_fb_{time.strftime('%Y%m%d_%H%M%S')}.json"))
    cfg = json.loads(cfgp.read_text(encoding="utf-8"))
    cfg.update(model_file=r["name"] + ".onnx", model_config=r["name"] + "_config.json", threshold=r["threshold_new"],
               threshold_grey=min(r["grey_new"], r["threshold_new"]),
               threshold_note=f"дообучение на {r['marks']} отметках пользователя ({r.get('finished')}), порог — "
                              f"та же доля ложных на калибровочных чистых, что у {r['base_model']}")
    cfgp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    _reload_url_model()
    print(f"[сервис] поставлена модель адресов {r['name']}", flush=True)
    return {**retrain_status(), "done": "новая модель поставлена"}


# ----------------------------------------------------------------- HTTP
class Handler(BaseHTTPRequestHandler):
    model: EmailModel = None
    verbose = False
    port = 8765

    def _cors(self):
        origin = self.headers.get("Origin", "")
        # отвечаем только расширениям браузера, а не обычным сайтам
        if origin.startswith(("chrome-extension://", "extension://", "moz-extension://")):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Headers", f"Content-Type, {SECRET_HEADER}")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._cors()
            self.end_headers()
            self.wfile.write(body)
        except ConnectionError:
            pass        # вкладку или окно расширения закрыли, не дождавшись ответа

    def _guard(self, post: bool) -> bool:
        """Версия 1.14: Host только 127.0.0.1/localhost этого порта (DNS rebinding), из браузера — только
        расширение (common/net_guard.py). False — ответ 403 уже отправлен."""
        if not net_guard.host_ok(self.headers.get("Host", ""), self.port):
            self._send(403, {"error": "forbidden host"})
            return False
        if post and not net_guard.origin_ok(self.headers):
            self._send(403, {"error": "forbidden origin"})
            return False
        return True

    def do_OPTIONS(self):
        if not self._guard(False):
            return
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        if not self._guard(False):
            return
        if self.path == "/health":
            m = self.model
            return self._send(200, {"status": "ok", "url_model": True, "version": VERSION, "nn_only": NN_ONLY,
                                    "mail_watch": MAIL is not None,
                                    "page_model": PAGE_NN is not None,
                                    "email_model": "ready" if m.ready else ("error" if m.error else "loading"),
                                    "email_device": m.device, "email_error": m.error,
                                    "feeds": FEEDS.status(), "age_check": AGE_CHECK})
        self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._guard(True):
            return
        if self.headers.get(SECRET_HEADER) != "1":
            return self._send(403, {"error": "forbidden"})
        try:
            n = min(int(self.headers.get("Content-Length", 0)), 2_000_000)
            data = json.loads(self.rfile.read(n) or b"{}")
            _req.mode = str(data.get("mode", "")) if isinstance(data, dict) else ""
            _req.age = not (isinstance(data, dict) and data.get("age") is False)
            if self.path == "/check_url":
                r = check_url(data)
                log = f"сайт  {r['level_text']:<10} {r['domain']}"
            elif self.path == "/check_email":
                r = check_email(data, self.model)
                log = f"письмо {r['level_text']:<10} ссылок {r['links_checked']}"
            elif self.path == "/feedback":
                r = user_lists.mark(str(data.get("url", "")), str(data.get("label", "")),
                                    str(data.get("level", "")), data.get("p") or 0)
                r["ms"] = 0
                log = f"отметка пользователя: {r['host']} -> {r['label']}"
            elif self.path == "/check_link":
                r = check_hover(data)
                log = f"ссылка {r['level_text']:<10} {r['domain']}" + (f" (переходов: {r['hops']})" if r["hops"] else "")
            elif self.path == "/analyze_link":
                r = analyze_link(data)
                log = f"анализ ссылки {r.get('level_text', '')}: {r.get('domain', '')} (шагов: {r.get('hops', 0)})"
            elif self.path == "/check_links":
                r = check_links(data)
                log = f"ссылки страницы: {len(r['links'])}"
            elif self.path == "/check_ads":
                t0 = time.perf_counter()
                page = str(data.get("page", ""))[:2000]
                items = data.get("items") or []
                res = ADS_NN.predict(items, regdom_of(page) if page.startswith("http") else "", regdom_of) if ADS_NN else []
                r = {"items": res, "ads": sum(x["ad"] for x in res), "ms": round((time.perf_counter() - t0) * 1000, 1)}
                log = f"реклама: {r['ads']} из {len(res)} ({regdom_of(page) if page.startswith('http') else ''})"
            elif self.path == "/check_download":
                r = check_download(data)
                log = f"скачивание {r['level_text']:<10} {r['domain']} ({r['kind']['kind']})"
            elif self.path == "/retrain":
                act = str(data.get("action", "status"))
                r = (retrain_start() if act == "start" else retrain_apply() if act == "apply"
                     else retrain_apply(rollback=True) if act == "rollback" else retrain_status())
                r["ms"] = 0
                log = f"дообучение: {act}" + (f" ({r['error']})" if r.get("error") else "")
            elif self.path.startswith("/mail/") and MAIL is not None:
                t0 = time.perf_counter()
                try:
                    r = mail_api(self.path, data if isinstance(data, dict) else {})
                except KeyError:
                    return self._send(404, {"error": "not found"})
                r["ms"] = round((time.perf_counter() - t0) * 1000, 1)
                log = f"почта: {self.path[6:]}" + (f" ({r['error']})" if r.get("error") else "")
            elif self.path == "/update_feeds":
                t0 = time.perf_counter()
                r = FEEDS.update()
                r["ms"] = round((time.perf_counter() - t0) * 1000, 1)
                log = "списки фишинга обновлены: " + ", ".join(
                    f"{k} {v.get('count', 0)}" + (f" (ошибка: {v['error']})" if v.get("error") else "")
                    for k, v in r["sources"].items())
            else:
                return self._send(404, {"error": "not found"})
            print(f"[{time.strftime('%H:%M:%S')}] {log}  ({r['ms']} мс)", flush=True)
            self._send(200, r)
        except Exception as e:
            import traceback
            print(f"[сервис] ошибка {self.path}: {type(e).__name__}: {e}\n" + "".join(traceback.format_exc().splitlines(True)[-6:]), flush=True)
            self._send(500, {"error": f"{type(e).__name__}: {e}"})

    def log_message(self, fmt, *args):  # стандартный лог слишком шумный
        if self.verbose:
            super().log_message(fmt, *args)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-email", action="store_true", help="не грузить модель писем")
    ap.add_argument("--no-age", action="store_true", help="не узнавать возраст домена (RDAP/WHOIS)")
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--no-mail", action="store_true", help="не запускать почтового сторожа")
    ap.add_argument("--nn-only", action="store_true", help="только нейросети: без списков, белого списка и правил")
    a = ap.parse_args()
    Handler.verbose = a.verbose
    Handler.port = a.port
    global AGE_CHECK, NN_ONLY
    AGE_CHECK = not a.no_age
    NN_ONLY = a.nn_only
    if NN_ONLY:
        print("[сервис] режим «только нейросеть»: списки, белый список и правила для сайтов выключены", flush=True)
    st = FEEDS.status()
    print(f"[сервис] списки фишинга: {st['urls']} адресов"
          + ("" if st["urls"] else " (пусто: нажмите «Обновить списки» в окне расширения)"), flush=True)
    if a.no_email:
        Handler.model = type("Off", (), {"ready": False, "error": "отключена (--no-email)", "device": None})()
    else:
        Handler.model = EmailModel()
    verdict("https://example.com")  # прогрев модели сайтов
    global MAIL
    if not a.no_mail:
        MAIL = mail_watch.MailWatch()
        MAIL.start()
        s = MAIL.settings
        print(f"[почта] сторож: {'подключён ' + s['address'] if s['connected'] else 'не подключён'}, "
              f"режим {s['mode']}, модель {'есть' if MAIL.model.available() else 'нет'}", flush=True)
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), Handler)
    print(f"[сервис] Фишинг-щит слушает http://127.0.0.1:{a.port}  (Ctrl+C — остановить)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[сервис] остановлен")


if __name__ == "__main__":
    main()
