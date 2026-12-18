"""Проверка отправителя письма: дополнительные признаки к вердикту нейросети по тексту.

Нейросеть (XLM-RoBERTa) видит только тему и текст письма. Но многое о письме говорит
«конверт», а не текст: кто его на самом деле отправил, куда уйдёт ответ, что вложено.
Этот модуль — не модель, а набор понятных проверок. Каждая проверка возвращает признак
с силой strong / medium / weak и человеческим объяснением для плашки. Итоговый уровень
письма считает сервис (server/app.py, check_email): признаки отправителя поднимают
уровень, но решение по тексту всё равно принимает нейросеть.

Проверки:
  auth        результаты SPF / DKIM / DMARC из заголовка Authentication-Results, который
              добавил почтовый сервер получателя (Gmail: mx.google.com, Mail.ru: mxs.mail.ru)
  brand_name  в имени отправителя бренд («Госуслуги», «Т-Банк»), а адрес не с его домена
  free_mail   имя «банк / служба поддержки / администрация», а адрес — бесплатный ящик
  name_addr   в имени отправителя написан один адрес, а письмо пришло с другого
  lookalike   домен отправителя похож на домен бренда (sberbankk.ru, g0suslugi.ru)
  reply_to    ответ уйдёт на другой домен (особенно на бесплатный ящик)
  attach      опасные вложения по имени файла: программы, двойное расширение (.pdf.exe),
              вложенные html-страницы, документы с макросами. Сами файлы не открываются и
              не проверяются — это задача антивируса.
Подмена текста ссылки (в тексте одно, ведёт на другое) проверяется в server/app.py
(check_link), там же, где ссылки проверяет модель адресов.
"""
import re
from email.parser import HeaderParser
from email.policy import default as default_policy
from email.utils import getaddresses, parseaddr

from common.brand_guard import _is_official, foreign_brands_in_text, load_brands
from common.typosquat import lookalike
from common.url_features_v2 import registered_domain

# бесплатные почтовые сервисы: письмо с них не может быть официальным письмом банка
FREE_MAIL = {
    "gmail.com", "googlemail.com", "mail.ru", "bk.ru", "inbox.ru", "list.ru", "internet.ru", "yandex.ru",
    "ya.ru", "yandex.com", "yandex.by", "yandex.kz", "yandex.ua", "rambler.ru", "lenta.ru", "autorambler.ru",
    "ro.ru", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com", "aol.com",
    "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me", "gmx.com", "gmx.net", "gmx.de",
    "mail.com", "zoho.com", "yopmail.com", "tutanota.com", "tuta.io", "qq.com", "163.com", "126.com",
    "ukr.net", "i.ua", "meta.ua", "tut.by", "mail.ua", "seznam.cz", "web.de", "libero.it", "orange.fr",
}

# дополнительные написания брендов в имени отправителя (в справочнике брендов — написания для адресов)
NAME_ALIASES = {
    "Т-Банк (Тинькофф)": ["т-банк", "т банк", "тбанк", "t-bank", "t-банк", "тинькоф"],
    "Альфа-Банк": ["альфа-банк", "альфа банк", "alfa-bank", "alfa bank"],
    "Госуслуги": ["госуслуг", "гос услуг", "gosuslug"],
    "ФНС (nalog)": ["налоговая", "налоговой", "фнс россии", "федеральная налоговая"],
    "Почта России": ["почта россии", "russian post"],
    "Сбербанк": ["сбербанк", "сбер ", "сбер:", "sberbank", "сбербанк онлайн"],
    "ВТБ": ["втб"],
    "Озон / Озон Банк": ["ozon", "озон"],
    "Wildberries": ["wildberries", "вайлдберриз", "валдберис"],
}

# официальные почтовые домены брендов сверх справочника адресов (замер на своей почте, scripts/36):
# «Госуслуги Москвы» пишут с mos.ru, Яндекс — с yandex-team.ru, ЮMoney — с yamoney.ru
EXTRA_OFFICIAL = {
    "Госуслуги": ["mos.ru", "gosuslugi.ru", "gosuslugi.mos.ru"],
    "Яндекс": ["yandex-team.ru", "yamoney.ru", "yoomoney.ru"],
    "Т-Банк (Тинькофф)": ["t-bank.ru", "tinkoff.ru", "tbank.ru"],
    "Сбербанк": ["spasibosberbank.ru", "spasibosb.ru", "sberbank.ru", "sber.ru", "sberbank.com"],
}


def official_of(brand: str) -> list:
    b = load_brands().get(brand, {})
    return list(b.get("official", [])) + EXTRA_OFFICIAL.get(brand, [])


def brands_of(dom: str) -> set:
    """Бренды, официальным доменом которых является dom."""
    return {b for b in load_brands() if dom and _is_official(dom, official_of(b))}


def same_owner(a: str, b: str) -> bool:
    """Один владелец: тот же домен или официальные домены одного бренда (t-bank.ru и tinkoff.ru)."""
    return bool(a and b and (a == b or brands_of(a) & brands_of(b)))

# «служебные» имена, под которыми мошенники пишут с бесплатных ящиков
SERVICE_WORDS = re.compile(
    r"(банк|bank|служба безопасности|служба поддержки|техподдержка|техническая поддержка|поддержка|"
    r"security|support|helpdesk|help desk|admin|администрац|администратор|billing|account team|"
    r"служба доставки|бухгалтерия|казначейство|налогов|госуслуг|пенсионн|минздрав|полиция|мвд|"
    r"verification|verify|notification|уведомлени)", re.I)

DANGER_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi", "msp",
    "cpl", "jar", "ps1", "psm1", "lnk", "reg", "iso", "img", "vhd", "vhdx", "appx", "msix", "sct", "chm",
    "scf", "url", "inf", "application", "gadget", "apk",
}
PAGE_EXT = {"htm", "html", "shtml", "xhtml", "svg", "mht", "mhtml"}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "cab", "ace", "arj", "gz", "tgz", "bz2", "xz", "z"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "rtf",
           "odt", "csv", "mp3", "mp4", "avi"}
RTLO = "‮"

WEIGHT = {"strong": 2, "medium": 1, "weak": 0}


def regdom(addr_or_host: str) -> str:
    host = (addr_or_host or "").lower().strip().rsplit("@", 1)[-1].strip(">. ")
    if not host or "." not in host:
        return ""
    try:
        return registered_domain(host, private=False) or host
    except Exception:
        return host


def _sig(code, strength, text):
    return {"code": code, "strength": strength, "text": text}


# ------------------------------------------------------------------ заголовки
def parse_headers(raw: str) -> dict:
    """Нужные поля из исходных заголовков письма («Показать оригинал» / «Служебные заголовки»)."""
    raw = (raw or "").replace("\r\n", "\n")
    cut = raw.find("\n\n")                       # заголовки заканчиваются пустой строкой
    if cut > 0:
        raw = raw[:cut + 1]
    msg = HeaderParser(policy=default_policy).parsestr(raw, headersonly=True)

    def get(name):
        try:
            v = msg.get(name)
            return str(v) if v is not None else ""
        except Exception:
            return ""

    def get_all(name):
        try:
            return [str(v) for v in (msg.get_all(name) or [])]
        except Exception:
            return []

    name, addr = parseaddr(get("From"))
    reply = [a for _, a in getaddresses([get("Reply-To")]) if "@" in a]
    return {"from_name": name, "from_addr": addr.lower(), "reply_to": [r.lower() for r in reply],
            "return_path": parseaddr(get("Return-Path"))[1].lower(),
            "auth": parse_auth(get_all("Authentication-Results")),
            "has_headers": bool(get("From") or get("Received"))}


def parse_auth(values: list) -> dict:
    """Authentication-Results: берём ВЕРХНИЙ заголовок — его поставил сервер получателя.
    Нижние могли прийти вместе с письмом и быть подделаны отправителем."""
    if not values:
        return {}
    a = re.sub(r"\s+", " ", values[0])
    out = {"server": a.split(";")[0].strip()[:60]}
    for k in ("spf", "dkim", "dmarc"):
        m = re.search(r"(?<![\w.])" + k + r"=(\w+)", a, re.I)
        out[k] = m.group(1).lower() if m else "none"
    m = re.search(r"dmarc=\w+\s*\([^)]*?\bp=(\w+)", a, re.I)
    if m:
        out["policy"] = m.group(1).lower()
    m = re.search(r"header\.from=([\w.-]+)", a, re.I)
    if m:
        out["header_from"] = m.group(1).lower()
    m = re.search(r"header\.(?:i|d)=@?([\w.-]+)", a, re.I)
    if m:
        out["dkim_domain"] = m.group(1).lower()
    m = re.search(r"smtp\.mailfrom=\S*?@?([\w-]+(?:\.[\w-]+)+)", a, re.I)
    if m:
        out["mailfrom"] = m.group(1).lower()
    return out


# ------------------------------------------------------------------ проверки
def check_auth(auth: dict, from_dom: str) -> list:
    if not auth:
        return []
    spf, dkim, dmarc = auth.get("spf", "none"), auth.get("dkim", "none"), auth.get("dmarc", "none")
    d = from_dom or auth.get("header_from", "")
    if dmarc == "fail":
        # p=none: владелец домена сам не просит отклонять такие письма (часто это пересылка) — признак слабее
        soft = auth.get("policy") == "none"
        return [_sig("dmarc_fail", "medium" if soft else "strong",
                     f"почтовый сервер не подтвердил отправителя (DMARC не пройден): письмо отправлено "
                     f"не с серверов {d}, адрес, скорее всего, подделан")]
    if dmarc == "pass":
        return []
    if dkim != "pass" and spf in ("fail", "softfail"):
        return [_sig("spf_fail", "strong" if spf == "fail" else "medium",
                     f"сервер {d} не разрешал отправлять это письмо (SPF: {spf}), подписи DKIM нет")]
    if dkim in ("fail", "permerror") and spf != "pass":
        return [_sig("dkim_fail", "medium", "подпись письма (DKIM) не сошлась: письмо могли изменить в пути")]
    if dkim != "pass" and spf != "pass":
        return [_sig("no_auth", "weak", "отправитель не подтверждён ни SPF, ни DKIM")]
    return []


def _name_brands(name: str, from_dom: str) -> list:
    """Бренды в имени отправителя, для которых домен отправителя не официальный."""
    low = " " + (name or "").lower() + " "
    if not from_dom:
        return []
    found = [b for b, _ in foreign_brands_in_text(name, from_dom)]
    brands = load_brands()
    for brand, aliases in NAME_ALIASES.items():
        if brand in found or brand not in brands:
            continue
        if any(a in low for a in aliases):
            found.append(brand)
    if any(_is_official(from_dom, official_of(b)) for b in found):
        return []                     # письмо от одного из упомянутых брендов
    return found


def check_name(name: str, addr: str) -> list:
    out = []
    dom = regdom(addr)
    if not dom:
        return out
    free = dom in FREE_MAIL
    # 1) в имени — адрес, не совпадающий с настоящим: "security@sberbank.ru" <x@evil.top>
    for shown in re.findall(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name or ""):
        sd = regdom(shown)
        if sd and sd != dom:
            out.append(_sig("name_addr", "strong",
                            f"в имени отправителя написан адрес на {sd}, а письмо пришло с {dom}"))
            break
    # 2) бренд в имени, а домен чужой
    brands = _name_brands(name, dom)
    if brands:
        b = brands[0]
        off = load_brands()[b]["official"][0].replace(".*", ".com")
        if free:
            out.append(_sig("brand_free", "strong",
                            f"письмо подписано «{name.strip()[:40]}», но пришло с бесплатного ящика {addr}, "
                            f"а официальные письма приходят с {off}"))
        else:
            out.append(_sig("brand_name", "medium",
                            f"письмо подписано «{name.strip()[:40]}», но пришло не с официального домена {off}, а с {dom}"))
    elif free and SERVICE_WORDS.search(name or ""):
        out.append(_sig("service_free", "medium",
                        f"имя отправителя «{name.strip()[:40]}», но адрес — личный бесплатный ящик {addr}"))
    # 3) домен отправителя похож на домен бренда
    lk = lookalike(dom)
    if lk:
        out.append(_sig("lookalike", "strong", f"адрес отправителя: {lk[2]}"))
    return out


def check_reply_to(reply_to: list, addr: str, name: str = "", verified: bool = False) -> list:
    dom = regdom(addr)
    for r in reply_to or []:
        rd = regdom(r)
        if not rd or not dom or same_owner(rd, dom):
            continue
        if rd in FREE_MAIL and dom not in FREE_MAIL:
            # подтверждённые сервисы (школьные платформы, формы) пересылают письма людей с Reply-To на их
            # личный ящик — это нормально, если отправитель не выдаёт себя за банк или службу поддержки
            claims = bool(_name_brands(name, rd) or SERVICE_WORDS.search(name or ""))
            return [_sig("reply_free", "medium" if (claims or not verified) else "weak",
                         f"ответ на письмо уйдёт не на {dom}, а на личный ящик {r}")]
        if _name_brands(name, rd) and not _name_brands(name, dom):
            continue                     # ответ идёт на официальный домен бренда — это нормально
        return [_sig("reply_other", "weak", f"ответ на письмо уйдёт на другой домен: {rd}")]
    return []


def check_attachments(names: list, verified: bool = False) -> list:
    """verified: отправитель подтверждён DMARC. Тогда html-вложения и макросы — только пометка
    (банки присылают выписки в .html), а программы и двойные расширения — всё равно сильный признак."""
    out = []
    for n in names or []:
        n = str(n).strip()
        if not n:
            continue
        low = n.lower().rstrip(". ")
        if RTLO in n:
            out.append(_sig("attach_rtlo", "strong",
                            f"во вложении «{n[:60]}» спрятан символ разворота текста: настоящее расширение другое"))
            continue
        parts = low.rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        prev = parts[-2] if len(parts) > 2 else ""
        if ext in DANGER_EXT:
            if prev in DOC_EXT or re.search(r"\s{3,}\.\w+$", low):
                out.append(_sig("attach_double", "strong",
                                f"вложение «{n[:60]}» притворяется документом (.{prev}), а на деле это программа (.{ext})"))
            else:
                out.append(_sig("attach_exec", "strong",
                                f"во вложении программа или скрипт: «{n[:60]}» — не открывайте"))
        elif ext in PAGE_EXT:
            out.append(_sig("attach_html", "medium",
                            f"вложение-веб-страница «{n[:60]}»: такие файлы часто открывают поддельную форму входа"))
        elif ext in MACRO_EXT:
            out.append(_sig("attach_macro", "medium", f"документ с макросами «{n[:60]}»: не включайте макросы"))
        elif ext in ARCHIVE_EXT and prev in DOC_EXT:
            out.append(_sig("attach_double", "medium", f"архив притворяется документом: «{n[:60]}»"))
        elif ext in ARCHIVE_EXT:
            out.append(_sig("attach_archive", "weak", f"во вложении архив «{n[:60]}»: внутри может быть программа"))
    if verified:
        for s in out:
            if s["code"] in ("attach_html", "attach_macro"):
                s["strength"] = "weak"
    # один и тот же признак по нескольким файлам показываем один раз
    seen, uniq = set(), []
    for s in out:
        if s["code"] not in seen:
            seen.add(s["code"])
            uniq.append(s)
    return uniq


def link_mismatch_ok(shown: str, actual: str, s: dict = None) -> bool:
    """Подмена текста ссылки безобидна? (в тексте написан один сайт, а ведёт ссылка на другой)
      * оба домена принадлежат одному бренду (t-bank.ru -> tinkoff.ru);
      * отправитель подтверждён DMARC, и в тексте ссылки — его собственный сайт: ссылка идёт через
        его сервис рассылок (sberbank.ru -> sendsay.ru, yaklass.ru -> mckl.ru);
      * отправитель подтверждён и сам является официальным доменом бренда, а ссылка ведёт к нему же.
    Сама ссылка в любом случае проверяется моделью адресов — снимается только признак подмены."""
    if same_owner(shown, actual):
        return True
    if s and s.get("verified") and s.get("domain"):
        d = s["domain"]
        if same_owner(shown, d):
            return True
        if brands_of(d) and same_owner(actual, d):
            return True
    return False


# ------------------------------------------------------------------ итог
ORDER =["safe", "notice", "spam", "caution", "danger"]


def _max(*levels):
    return max(levels, key=ORDER.index)


def combine(text_level: str, links_level: str, s: dict, p_phish: float = 0.0, danger_thr: float = 0.70):
    """Итоговый уровень письма: вердикт нейросети по тексту + ссылки + признаки отправителя.
    Возвращает (уровень, пояснение или None).
      * признаки отправителя сами по себе дают не выше «осторожно» (одиночный сильный признак);
      * если и текст подозрителен (модель: «признаки фишинга»), а отправитель не настоящий — «опасно»;
      * обратное правило: текст лишь немного похож на фишинг (ниже порога «опасно»), но отправитель
        подтверждён DMARC/DKIM, ссылки чистые и других признаков нет — уровень снижается до «внимание»."""
    level = _max(text_level, links_level, s["level"])
    note = None
    if text_level in ("caution", "danger") and (s["strong"] or s["medium"]):
        if level != "danger":
            note = "текст письма похож на фишинговый, и отправитель не тот, за кого себя выдаёт"
        level = "danger"
    elif text_level == "spam" and s["strong"]:
        level = _max(level, "caution")
    elif (text_level == "caution" and p_phish < danger_thr and s["verified"] and links_level == "safe"
          and s["level"] == "safe"):
        level = "notice"
        note = (f"отправитель подтверждён ({s['domain']}, DMARC/DKIM), поэтому уровень снижен до «внимание»: "
                f"текст похож на фишинг лишь отчасти")
    return level, note


def analyze(data: dict) -> dict:
    """data: headers (сырые заголовки, если удалось получить), sender, sender_name, reply_to,
    attachments (имена файлов). Поля из заголовков точнее, чем из интерфейса почты."""
    h = parse_headers(data.get("headers", "")) if data.get("headers") else {}
    addr = (h.get("from_addr") or str(data.get("sender", ""))).lower().strip()
    name = h.get("from_name") or str(data.get("sender_name", "") or "")
    if name.strip().lower() == addr:
        name = ""
    reply = h.get("reply_to") or [str(x).lower() for x in (data.get("reply_to") or []) if "@" in str(x)]
    auth = h.get("auth") or {}
    dom = regdom(addr)
    # подтверждён: DMARC пройден для домена из поля From или подпись DKIM поставлена этим же доменом
    verified = bool(dom) and (
        (auth.get("dmarc") == "pass" and regdom(auth.get("header_from", dom)) == dom) or
        (auth.get("dkim") == "pass" and regdom(auth.get("dkim_domain", "")) == dom))

    signals = check_auth(auth, dom) + check_name(name, addr) + check_reply_to(reply, addr, name, verified) \
        + check_attachments(data.get("attachments") or [], verified)
    strong = sum(s["strength"] == "strong" for s in signals)
    medium = sum(s["strength"] == "medium" for s in signals)
    # программа под видом документа (.pdf.exe, скрытый разворот текста) — честные письма так не делают
    critical = any(s["code"] in ("attach_double", "attach_rtlo") and s["strength"] == "strong" for s in signals)
    level = ("danger" if strong >= 2 or critical else "caution" if strong == 1 or medium >= 2
             else "notice" if medium == 1 else "safe")

    if auth:
        summary = f"SPF {auth.get('spf')}, DKIM {auth.get('dkim')}, DMARC {auth.get('dmarc')}"
    else:
        summary = "заголовки письма недоступны, проверены имя, адрес и вложения"
    return {"level": level, "signals": signals, "strong": strong, "medium": medium,
            "auth": auth, "verified": bool(verified), "from": addr, "from_name": name, "domain": dom,
            "reply_to": reply, "auth_summary": summary, "headers_used": bool(h.get("has_headers"))}
