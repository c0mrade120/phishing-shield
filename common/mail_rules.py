"""Почтовый сторож (версия 1.14): правила по заголовкам письма + итог вместе с нейросетью.

Четыре папки (утверждены Владимиром 18.11.2026), порядок проверки: Фишинг → Важное → Люди → Рассылки.
  people      «Люди»     — письмо написал человек лично вам или группе (не noreply и не массовое)
  important   «Важное»   — коды, вход с нового устройства, пароль, списания, Госуслуги/налоговая/вуз,
                           напоминания о платежах, предупреждения; ТОЛЬКО от подтверждённого отправителя
  newsletters «Рассылки» — подписки, реклама, спам, соцсети, холодные предложения
  phishing    «Фишинг»   — призы, казино, ставки, «заработок», кража паролей и денег;
                           «важное» от неподтверждённого отправителя тоже сюда
Не уверен → папки нет, письмо остаётся во «Входящих».

Здесь только то, что видно по конверту и заголовкам (List-Unsubscribe, Precedence, noreply,
SPF/DKIM/DMARC, переписка, адреса из «Отправленных», личные правила пользователя) и простые
ключевые слова. Текст письма разбирает нейросеть (models/mail4_*), итог — decide().
Используется и сервисом (server/mail_watch.py), и слабым учителем при разметке (scripts/68_*).
"""
import email
import email.utils
import hashlib
import html
import json
import os
import re
import threading
import time
from email.header import decode_header, make_header
from pathlib import Path

from common.paths import ROOT
from common.sender_check import parse_auth, regdom, analyze as sender_analyze, FREE_MAIL, brands_of, _name_brands
from common.brand_guard import brand_mention, foreign_brands_in_text
from common.typosquat import lookalike


def impersonation(name: str, subject: str, dom: str, host: str) -> str:
    """Бренд, за который выдаёт себя письмо с чужого домена (имя отправителя, сам домен или тема), или ''.
    Подпись DKIM у похожего домена (sberbank-online.ru) проходит — поэтому «подтверждён» ещё не значит «настоящий»."""
    if not dom or dom in FREE_MAIL or brands_of(dom):
        return ""
    nb = _name_brands(name, dom)
    if nb:
        return nb[0]
    bm = brand_mention("http://" + host + "/", dom)
    if bm and bm[2]:                      # бренд в самом зарегистрированном домене: tbank-secure.ru
        return bm[0]
    lk = lookalike(dom)
    if lk:
        return lk[0] if isinstance(lk, (list, tuple)) else str(lk)
    fb = foreign_brands_in_text(subject or "", dom, limit=1)
    return fb[0][0] if fb else ""

FOLDERS = ["people", "important", "newsletters", "phishing"]
FOLDER_RU = {"people": "Люди", "important": "Важное", "newsletters": "Рассылки", "phishing": "Фишинг"}
RU_FOLDER = {v: k for k, v in FOLDER_RU.items()}

USER_DIR = Path(os.environ.get("PG_USER_DIR") or ROOT / "data" / "user")     # PG_USER_DIR — только для проверок
RULES_FILE = USER_DIR / "mail_rules.json"

# ------------------------------------------------------------------ слова
NOREPLY = re.compile(r"(?:^|[._+-])(no-?reply|do-?not-?reply|donotreply|noreply|mailer(-daemon)?|bounce[s]?|"
                     r"notification[s]?|notify|alert[s]?|news(letter)?|digest|marketing|promo|info|hello|team|"
                     r"robot|auto|postmaster|support|service|billing|account[s]?|security|updates?|mail)(?:$|[._+-])", re.I)

# «Важное»: коды, входы, пароли, деньги, госорганы, напоминания об оплате, предупреждения.
# IMP_STRONG ищется и в теме, и в тексте; IMPORTANT_WORDS (шире: госорганы, заказы, билеты) — только в теме,
# иначе любая рассылка Госуслуг или магазина попадала бы в «Важное».
_IMP_STRONG = (
    r"код(?:а)? (?:подтверждения|доступа|для входа|входа|авторизации|восстановления)|одноразов\w+ (?:код|пароль)|"
    r"\b(?:verification|security|confirmation|login|one[- ]time|sign[- ]in|access) code\b|\bOTP\b|"
    r"вход (?:в (?:аккаунт|учётную запись|учетную запись|личный кабинет)|с нового (?:устройства|компьютера))|новый вход|"
    r"выполнен вход|входит в ваш аккаунт|доступ с нового|подтвердите (?:вход|авторизацию)|вы вошли в|"
    r"информация для авторизации|"
    r"new (?:sign[- ]in|login|device)|sign[- ]in attempt|"
    r"(?:смен|изменени|сброс|восстановлени|добавлени)\w* пароля|пароль (?:\w+ )?(?:изменён|изменен|добавлен)|"
    r"код\w* безопасности|оповещени\w* (?:системы )?безопасности|двухфакторн\w+|\b2FA\b|"
    r"аутентификаци\w+ (?:подключена|включена|по электронной почте)|"
    r"запрос на вывод|вывод средств|сняти\w+ средств|ордер\w* .{0,25}выполнен|"
    r"password (?:reset|change|changed)|"
    r"reset your password|"
    r"списан\w* (?:с|со|\d)|оплат\w+ (?:прошла|получена|подписки|заказа)|платёж (?:прошёл|принят|отклонён)|"
    r"зачислен\w* (?:на|\d)|кассов\w+ чек|электронн\w+ чек|квитанц\w+ (?:об|по|от)|выписк\w+ по (?:счёту|счету|карте)|"
    r"счёт на оплату|счет на оплату|отч[её]т брокера|брокерск\w+ отч[её]т|"
    r"\b(?:payment (?:received|confirmation|failed|due)|receipt for your|your receipt)\b|"
    r"напоминани\w* (?:об|о) (?:оплате|платеже|продлении)|подписка (?:продлена|истекает|будет продлена|закончится)|"
    r"(?:subscription|plan) (?:renew|expir)|"
    r"предупреждени\w+ безопасности|подозрительн\w+ (?:активност|вход)|security alert|unusual (?:activity|sign)|"
    r"блокировк\w+ (?:карты|счёта|счета|аккаунта)|(?:карта|аккаунт|счёт|счет) заблокирован")
IMP_STRONG = re.compile(_IMP_STRONG, re.I)
IMPORTANT_WORDS = re.compile(
    _IMP_STRONG + r"|^\s*вход в |\bчек\b|оплатите (?:госпошлину|штраф|налог|счёт|счет|задолженность)|к оплате|"
    r"задолженност\w+|начислен\w* (?:налог|штраф)|штраф\w* (?:гибдд|№)|"
    r"квитанц\w+|выписк\w+|\b(?:receipt|invoice|refund)\b|"
    r"госуслуг|налогов\w+|\bфнс\b|пенси\w+ фонд|\bсфр\b|деканат|зачётн|результат\w* (?:гиа|егэ|огэ|экзамен)|"
    r"расписани\w+ (?:занятий|экзаменов|сессии)|приём документов|"
    r"заказ (?:№|номер|\d|доставлен|ждёт|ждет|прибыл|передан|получен)|в пункте выдачи|в постамат|"
    r"посылк\w+ (?:№|прибыл|ждёт|ждет)|трек[- ]номер|tracking number|your package|"
    r"запись (?:к врачу|на приём|на прием)|ваш\w* билет|билет\w* (?:№|оформлен|куплен)|бронировани\w+ (?:подтвержден|№)|"
    r"booking confirm|e-?ticket|boarding pass|new (?:ssh |gpg )?key (?:was )?added|ключ\w* (?:ssh )?добавлен|"
    r"storage is (?:almost )?full|хранилище .{0,15}заполнен", re.I)
# промокоды и купоны: «код» здесь — скидка, а не код подтверждения (стресс-тест 19.11: «Промокод на 300 ₽» → Важное)
PROMO_WORDS = re.compile(r"промокод|промо-код|купон|код\w* на скидку|скидк\w+ по коду|по коду|code for \d+% off|"
                         r"promo ?code|coupon|discount code|кешбэк|кэшбэк|бонусн\w+ (?:рубл|балл)", re.I)
from common.link_expand import SHORTENERS as _SH  # noqa: E402
LINK_SKIP = set(_SH) | {"t.me", "telegram.me", "vk.com", "vk.cc", "wa.me", "youtu.be", "youtube.com", "ok.ru", "dzen.ru",
                        "instagram.com", "facebook.com", "twitter.com", "x.com", "tiktok.com", "rutube.ru", "linkedin.com",
                        # сервисы рассылок и счётчики кликов (замер на своих ящиках 19.11)
                        "sendgrid.net", "mandrillapp.com", "mailgun.org", "mailgun.net", "sparkpostmail.com", "amazonses.com",
                        "googleapis.com", "list-manage.com", "mcsv.net", "mailchimp.com", "sendpulse.com", "unisender.com",
                        "mindbox.ru", "streamstat.ru", "streamsub.ru", "exacttarget.com", "rs6.net", "hubspotlinks.com",
                        "sendsay.ru", "esputnik.com", "cmail19.com", "createsend.com", "constantcontact.com", "klaviyo.com",
                        "mailerlite.com", "brevo.com", "sendibt3.com", "awstrack.me", "ct.sendgrid.net", "click.mailru.su",
                        "enkod.ru", "mck3.ru", "mckl.ru", "pstmrk.it", "sendibt2.com", "onelink.me", "forms.gle", "typeform.com",
                        "platformaofd.ru", "adtidy.info"}
MASS_HOST = re.compile(r"^(?:mailer|news|newsletter|email|e-mail|mail|info|promo|marketing|bulk|send|digest|em|m|go)\d*\.", re.I)

# «Фишинг» по смыслу (решение Владимира): призы, казино, ставки, «заработок», кража денег
PHISH_WORDS = re.compile(
    r"казино|casino|онлайн[- ]слот\w*|игровые автоматы|фриспин\w*|free ?spins?|ставк\w+ на спорт|букмекер\w*|\bбеттинг|"
    r"\bjackpot|джекпот|\blottery\b|лотере\w+|вы выиграли|you(?:'ve| have)? won|\bwinner\b|победител\w+ розыгрыша|"
    r"ваш приз|получите приз|claim your (?:prize|reward)|\bprize\b|"
    r"заработ\w+ (?:от|до|в день|без вложений|онлайн|на дому|\d)|доход от \d|пассивн\w+ доход|"
    r"удал[её]нн\w+ работ\w+ .{0,30}(?:\d+ ?(?:тыс|руб|₽|\$)|в день)|"
    r"компенсаци\w+ .{0,40}(?:положена|получите|выплат)|выплат\w+ .{0,30}(?:положена|ожидает вас)|"
    r"инвестиц\w+ .{0,30}(?:гарантир|\d+ ?%)|guaranteed (?:return|profit)|double your|crypto ?giveaway|"
    r"bitcoin (?:giveaway|investment)|\binheritance\b|наследств\w+ .{0,30}(?:родственник|фонд)|"
    r"(?:western union|moneygram)|nigeria|beneficiary|next of kin", re.I)

BULK_PRECEDENCE = {"bulk", "list", "junk"}

# ------------------------------------------------------------------ разбор письма


def hdr(v):
    try:
        return str(make_header(decode_header(v or "")))
    except Exception:
        return str(v or "")


def _addrs(v):
    return [a.lower() for _, a in email.utils.getaddresses([hdr(v)]) if "@" in a]


def body_of(msg, images: list = None):
    """images: если передан список, туда складываются байты картинок (для поиска QR-кодов)."""
    plain, htm, files = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        if images is not None and part.get_content_maintype() == "image" and len(images) < 6:
            try:
                b = part.get_payload(decode=True) or b""
                if 200 < len(b) < 6_000_000:
                    images.append(b)
            except Exception:  # noqa: BLE001
                pass
        fn = part.get_filename()
        if fn:
            files.append(hdr(fn)[:200])
            continue
        ct = part.get_content_type()
        if ct not in ("text/plain", "text/html"):
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            continue
        cs = part.get_content_charset() or "utf-8"
        try:
            t = payload.decode(cs, errors="replace")
        except LookupError:
            t = payload.decode("utf-8", errors="replace")
        (plain if ct == "text/plain" else htm).append(t)
    h = "\n".join(htm)
    links = re.findall(r"(?i)href=[\"'](https?://[^\"']+)", h)[:40]
    if plain and sum(len(p.strip()) for p in plain) > 40:
        body = "\n".join(plain)
        links = links or re.findall(r"https?://[^\s<>\"']+", body)[:40]
    else:
        t = re.sub(r"(?is)<(script|style|head).*?</\1>", " ", h)
        body = html.unescape(re.sub(r"<[^>]+>", " ", t)) or "\n".join(plain)
    return re.sub(r"\s+", " ", body).strip(), files, links


def parse_raw(raw: bytes) -> dict:
    """Письмо целиком (RFC822, как отдаёт IMAP) → поля, нужные сторожу. Те же имена, что в scripts/67."""
    msg = email.message_from_bytes(raw)
    name, frm = email.utils.parseaddr(hdr(msg.get("From")))
    images = []
    body, files, links = body_of(msg, images)
    try:
        from common.mail_links import qr_from_images
        qr = qr_from_images(images)
    except Exception:  # noqa: BLE001
        qr = []
    head = raw.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0][:20000].decode("utf-8", "replace")
    auth = parse_auth([str(x) for x in (msg.get_all("Authentication-Results") or [])])
    try:
        date = email.utils.parsedate_to_datetime(msg.get("Date")).isoformat()
    except Exception:
        date = ""
    frm = frm.lower()
    return {"msgid": (msg.get("Message-ID") or "").strip(), "from_addr": frm, "from_name": name[:200],
            "from_domain": frm.split("@")[-1] if "@" in frm else "",
            "to": _addrs(msg.get("To"))[:20], "cc": _addrs(msg.get("Cc"))[:20],
            "reply_to": _addrs(msg.get("Reply-To"))[:5],
            "list_unsub": bool(msg.get("List-Unsubscribe")), "list_id": hdr(msg.get("List-Id"))[:200],
            "precedence": hdr(msg.get("Precedence")).lower()[:30],
            "auto_submitted": hdr(msg.get("Auto-Submitted")).lower()[:40],
            "spf": auth.get("spf", ""), "dkim": auth.get("dkim", ""), "dmarc": auth.get("dmarc", ""),
            "dkim_domain": auth.get("dkim_domain", ""), "header_from": auth.get("header_from", ""),
            "in_reply_to": (msg.get("In-Reply-To") or "").strip()[:300],
            "references": (msg.get("References") or "").strip()[:2000],
            "date": date, "subject": hdr(msg.get("Subject"))[:500], "body": body[:8000],
            "attachments": files[:20], "links": links, "n_links": len(links), "headers_raw": head,
            "labels": [], "qr_links": qr[:5], "n_images": len(images)}


def model_text(m: dict) -> str:
    """Вход нейросети: тема + отправитель + текст (без заголовочных признаков — они в правилах)."""
    name = (m.get("from_name") or "").strip()
    sender = f"{name} <{m.get('from_addr', '')}>" if name else m.get("from_addr", "")
    body = re.sub(r"https?://\S+", " URL ", m.get("body") or "")
    body = re.sub(r"\S+@\S+\.\S+", " EMAIL ", body)
    return re.sub(r"\s+", " ", f"Тема: {m.get('subject', '')} \n От: {sender} \n {body}").strip()[:5000]


def subject_hash(subject: str) -> str:
    return hashlib.sha1((subject or "").encode("utf-8")).hexdigest()[:12]


# ------------------------------------------------------------------ признаки
def _links_feats(m: dict, dom: str) -> dict:
    """1.16: вердикт модели адресов по ссылкам письма и по адресам из QR-кодов (без сети)."""
    try:
        from common.mail_links import links_check
        qr = [q for q in (m.get("qr_links") or []) if str(q).lower().startswith(("http", "www."))]
        lk = links_check(list(m.get("links") or [])[:60], dom)
        qk = links_check(qr, dom) if qr else []
    except Exception:  # noqa: BLE001
        return {"bad_links": [], "qr_bad": [], "qr_urls": 0}
    return {"bad_links": [x for x in lk if x["level"] == "danger"],
            "qr_bad": [x for x in qk if x["level"] in ("danger", "caution")], "qr_urls": len(qr)}


def features(m: dict, contacts: set = frozenset(), owner: str = "") -> dict:
    addr = (m.get("from_addr") or "").lower()
    local = addr.split("@")[0]
    dom = regdom(addr)
    snd = sender_analyze({"headers": m.get("headers_raw", ""), "sender": addr,
                          "sender_name": m.get("from_name", ""), "reply_to": m.get("reply_to") or [],
                          "attachments": m.get("attachments") or []})
    to_all = list(m.get("to") or []) + list(m.get("cc") or [])
    body = (m.get("body") or "")[:3000]
    text = f"{m.get('subject', '')} \n {body}"
    subj = m.get("subject") or ""
    auth = snd.get("auth") or {}
    # подтверждён: DMARC/DKIM своего домена (как в sender_check) или SPF pass с тем же доменом конверта
    spf_ok = auth.get("spf") == "pass" and bool(dom) and regdom(auth.get("mailfrom", "")) == dom \
        and auth.get("dmarc") != "fail"
    host = addr.split("@")[-1]
    return {
        "addr": addr, "domain": dom, "free_mail": dom in FREE_MAIL,
        "noreply": bool(NOREPLY.search(local)) or (host != dom and bool(MASS_HOST.match(host))),
        "bulk": bool(m.get("list_unsub")) or (m.get("precedence") or "") in BULK_PRECEDENCE or bool(m.get("list_id")),
        "auto": (m.get("auto_submitted") or "") not in ("", "no"),
        "reply": bool(m.get("in_reply_to")) or subj.lower().startswith(("re:", "ответ:", "re[", "aw:", "fw:", "fwd:")),
        "contact": addr in contacts,
        "own": bool(owner) and addr == owner,
        "n_recipients": len(to_all),
        "verified": bool(snd["verified"] or spf_ok), "sender_level": snd["level"], "sender": snd,
        "important_kw": bool((IMPORTANT_WORDS.search(subj) or IMP_STRONG.search(body)) and not PROMO_WORDS.search(subj)),
        "important_subj": bool(IMPORTANT_WORDS.search(subj) and not PROMO_WORDS.search(subj)),
        "promo": bool(PROMO_WORDS.search(subj)),
        "impersonate": impersonation(m.get("from_name") or "", subj, dom, host),
        "qr_links": [q for q in (m.get("qr_links") or []) if q],
        "body_len": len((m.get("body") or "").strip()),
        **_links_feats(m, dom),
        "phish_kw": bool(PHISH_WORDS.search(text)),
        "n_links": int(m.get("n_links") or 0),
        "auth_known": bool(m.get("dmarc") or m.get("dkim") or m.get("spf")),
    }


# ------------------------------------------------------------------ личные правила пользователя
_lock = threading.Lock()


def load_rules() -> dict:
    try:
        d = json.loads(RULES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    d.setdefault("rules", [])          # [{"match": адрес или домен, "folder": "people"|...|"keep", "source", "time"}]
    return d


def save_rules(d: dict):
    USER_DIR.mkdir(parents=True, exist_ok=True)
    tmp = RULES_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(d, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(RULES_FILE)


def add_rule(match: str, folder: str, source: str = "user") -> dict:
    match = (match or "").strip().lower().lstrip("@")
    if not match or len(match) > 200 or not re.fullmatch(r"[\w.+-]+(@[\w.-]+)?", match):
        raise ValueError("адрес или домен")
    if folder not in FOLDERS + ["keep"]:
        raise ValueError("папка")
    with _lock:
        d = load_rules()
        d["rules"] = [r for r in d["rules"] if r["match"] != match]
        d["rules"].append({"match": match, "folder": folder, "source": source, "time": time.strftime("%Y-%m-%d %H:%M")})
        save_rules(d)
        return d


def del_rule(match: str) -> dict:
    match = (match or "").strip().lower().lstrip("@")
    with _lock:
        d = load_rules()
        d["rules"] = [r for r in d["rules"] if r["match"] != match]
        save_rules(d)
        return d


def user_rule(addr: str, rules: list):
    """Сначала точный адрес, затем домен (и его поддомены)."""
    addr = (addr or "").lower()
    dom = addr.split("@")[-1]
    exact = [r for r in rules if r["match"] == addr]
    if exact:
        return exact[-1]
    for r in sorted(rules, key=lambda r: -len(r["match"])):
        if "@" not in r["match"] and (dom == r["match"] or dom.endswith("." + r["match"])):
            return r
    return None


# ------------------------------------------------------------------ итог
# пороги нейросети: «уверенно» — для папок, которые убирают письмо из «Входящих», выше
THR = {"phishing": 0.80, "important": 0.70, "people": 0.70, "newsletters": 0.70}


def decide(m: dict, probs: dict = None, contacts: set = frozenset(), owner: str = "", rules: list = None,
           thr: dict = None) -> dict:
    """Итог: {"folder": people|important|newsletters|phishing|None, "conf": 0..1, "reason": "по-русски",
    "by": "rule"|"model"|"user"}. probs — выход нейросети {папка: вероятность} или None."""
    thr = {**THR, **(thr or {})}
    f = features(m, contacts, owner)
    p = probs or {}
    top = max(p, key=p.get) if p else None
    ptop = p.get(top, 0.0) if top else 0.0

    def out(folder, conf, reason, by):
        return {"folder": folder, "conf": round(float(conf), 3), "reason": reason, "by": by,
                "verified": f["verified"], "sender_level": f["sender_level"],
                "probs": {k: round(v, 3) for k, v in p.items()} if p else None}

    r = user_rule(f["addr"], rules if rules is not None else load_rules()["rules"])
    if r:
        if r["folder"] == "keep":
            return out(None, 1.0, f"ваше правило «не трогать»: {r['match']}", "user")
        return out(r["folder"], 1.0, f"ваше правило: {r['match']} → {FOLDER_RU[r['folder']]}", "user")
    if f["own"]:
        return out(None, 1.0, "письмо от вас самих", "rule")

    # 1) Фишинг
    if f["sender_level"] == "danger":
        return out("phishing", 0.95, "отправитель подделан: " + (f["sender"]["signals"][0]["text"] if f["sender"]["signals"] else "проверка не пройдена"), "rule")
    # официальный домен бренда с подписью (mos.ru, Сбер) — одной оценки нейросети по тексту мало (живой ящик 20.11)
    if p.get("phishing", 0) >= thr["phishing"] and not (f["verified"] and brands_of(f["domain"])):
        return out("phishing", p["phishing"], "нейросеть: текст похож на мошеннический", "model")
    looks_important = f["important_subj"] or p.get("important", 0) >= thr["important"]
    # 19.11 (стресс-тест): «важное» от имени бренда с чужого домена — фишинг, даже если у этого домена своя
    # подпись DKIM проходит (sberbank-online.ru, «Госуслуги» <noreply@mail-xyz.ru>)
    if f["impersonate"] and not f["contact"] and (looks_important or f["important_kw"] or p.get("phishing", 0) >= 0.5):
        return out("phishing", max(0.85, p.get("phishing", 0)),
                   f"письмо выдаёт себя за «{f['impersonate']}», но пришло с чужого домена {f['domain']}", "rule")
    # 1.16: QR-код со ссылкой (квишинг) и опасные ссылки письма
    if f["qr_urls"] and not f["contact"]:
        if f["qr_bad"]:
            return out("phishing", 0.9, f"в картинке письма QR-код со ссылкой на подозрительный сайт {f['qr_bad'][0]['domain']}", "rule")
        if not f["verified"] or f["impersonate"] or looks_important or f["important_kw"]:
            return out("phishing", 0.8, "ссылка спрятана в QR-коде на картинке, а отправитель не подтверждён или письмо "
                                        "требует срочных действий — так обходят проверку ссылок", "rule")
    # подпись своего домена есть и у мошенника, поэтому исключение — только официальные домены известных брендов
    # замер на своих ящиках: рассылки со ссылками t.me / bit.ly модель адресов считает «опасными» (41 ложный «Фишинг»),
    # поэтому — только уверенное «ОПАСНО» (p ≥ 0,95), без сокращателей и мессенджеров, и не у подтверждённых рассылок
    strong_bad = [b for b in f["bad_links"] if b["p"] >= 0.95 and b["domain"] not in LINK_SKIP]
    # 20.11 (живой ящик, 5 000 писем): у подтверждённых отправителей ссылки на сервисы форм, чеков и рассылок
    # (forms.gle, typeform, pstmrk.it, platformaofd.ru …) модель адресов считает «опасными» — 20 ложных «Фишингов»;
    # поэтому для подтверждённого отправителя ссылка решает, только если письмо ещё и выдаёт себя за чужой бренд
    # рассылки с «отписаться» без признаков подделки отправителя: ссылки там идут через счётчики кликов сервисов рассылок
    bulk_ok = f["bulk"] and f["sender_level"] in ("safe", "notice") and not f["impersonate"]
    if strong_bad and not f["contact"] and not bulk_ok and (not f["verified"] or f["impersonate"]):
        b = strong_bad[0]
        return out("phishing", max(0.85, b["p"]), f"ссылка в письме ведёт на опасный сайт {b['domain']} ({b['why']})", "rule")
    if looks_important and not f["verified"] and not f["contact"] and f["auth_known"] and not f["free_mail"]:
        return out("phishing", max(0.8, p.get("important", 0)),
                   f"похоже на важное письмо от сервиса, но отправитель {f['domain'] or '?'} не подтверждён (DKIM/DMARC)", "rule")
    if f["sender_level"] == "caution" and (f["phish_kw"] or p.get("phishing", 0) >= 0.5):
        return out("phishing", 0.85, "признаки подделки отправителя и мошеннический текст", "rule")
    # розыгрыши и бонусы настоящих магазинов и банков (подписанная рассылка с официального домена бренда) — «Рассылки»
    if f["phish_kw"] and not f["contact"] and p.get("phishing", 0) >= 0.5 and not (f["verified"] and f["bulk"] and brands_of(f["domain"])):
        return out("phishing", max(0.8, p["phishing"]), "призы, казино, ставки или «заработок»", "rule")

    # 2) Важное — только от подтверждённого отправителя
    # тема с явными словами «Важного» (код, вход, пароль, списание, отчёт брокера, госуслуги…) от подтверждённого
    # отправителя — «Важное», даже если нейросеть считает письмо рассылкой (так она путала отчёты брокера)
    if f["promo"] and (f["bulk"] or f["noreply"]) and not f["important_subj"]:
        return out("newsletters", max(0.9, p.get("newsletters", 0)), "промокод или купон — это реклама, а не код подтверждения", "rule")
    if f["verified"] and (p.get("important", 0) >= thr["important"] or f["important_subj"]):
        why = "код, вход, пароль, платёж или госуслуги" if f["important_kw"] else "нейросеть: важное уведомление"
        return out("important", max(p.get("important", 0), 0.9 if f["important_subj"] else 0),
                   f"{why}; отправитель подтверждён ({f['domain']})", "model" if p.get("important", 0) >= thr["important"] else "rule")

    # 3) Люди
    personal_hdr = not f["bulk"] and not f["noreply"] and not f["auto"]
    if personal_hdr and (f["contact"] or f["reply"]):
        why = "вы уже писали этому человеку" if f["contact"] else "ответ в вашей переписке"
        return out("people", 0.95, why, "rule")
    # 1.16: короткое письмо с личного бесплатного ящика без ссылок и без «отписаться» — человек
    if (personal_hdr and f["free_mail"] and f["n_links"] == 0 and f["body_len"] < 400 and not f["phish_kw"]
            and not f["qr_urls"] and p.get("phishing", 0) < 0.5 and f["sender_level"] in ("safe", "notice")):
        return out("people", max(0.8, p.get("people", 0)), "короткое письмо с личного ящика, без ссылок и рассылочных заголовков", "rule")
    if personal_hdr and p.get("people", 0) >= thr["people"]:
        return out("people", p["people"], "нейросеть: письмо от человека, не рассылка", "model")

    # 4) Рассылки
    if f["bulk"] and top in ("newsletters", None) or (f["bulk"] and p.get("newsletters", 0) >= 0.5):
        return out("newsletters", max(0.9, p.get("newsletters", 0)), "массовая рассылка (есть ссылка «отписаться» / List-Unsubscribe)", "rule")
    if p.get("newsletters", 0) >= thr["newsletters"] and not f["contact"]:
        return out("newsletters", p["newsletters"], "нейросеть: реклама, уведомление или рассылка", "model")
    if f["noreply"] and f["bulk"]:
        return out("newsletters", 0.85, "рассылка с адреса без ответа (noreply)", "rule")
    # 20.11 (живой ящик): уведомления сервисов с подтверждённого адреса без ответа (TradingView и т.п.), без слов
    # «Важного» — это «Рассылки» (утверждено: уведомления соцсетей и сервисов)
    if (f["noreply"] and f["verified"] and not f["important_kw"] and not f["contact"]
            and p.get("people", 0) < 0.5 and p.get("phishing", 0) < 0.5):
        return out("newsletters", max(0.75, p.get("newsletters", 0)), "уведомление сервиса с адреса без ответа (noreply)", "rule")
    return out(None, ptop, "не уверен — оставлено во «Входящих»", "model" if p else "rule")
