"""Пункт 9 плана (версия 1.10): «Безопасен ли этот вход» — анализ форм входа, регистрации и оплаты.

Расширение (extension/forms.js и inject.js) присылает только устройство формы, без введённых значений:
  page.forms = {asks: [...], dest: [{u, how}], codes: [...], oauth: [{p, u, how}], ctx: "подписи формы",
                exfil: ["домен", ...]}
  page.behaviors может содержать cred_sent_typing / cred_sent_foreign / cred_keylog (inject.js).

Здесь эти находки превращаются в сильные и слабые признаки с конкретным пояснением «почему опасно»
и в сводку для карточки-итога (пункт 12): что просят, куда уходит, что настораживает.
Сильный признак даёт «осторожно» (как и прочие признаки страницы в common/page_rules.py),
два сильных или сильный + молодой домен — «ОПАСНО».
"""
import re
from urllib.parse import urlsplit

from common.brand_guard import _is_official, foreign_brands_in_text
from common.url_features_v2 import registered_domain

ASK_TEXT = {
    "password": "пароль", "card": "номер карты", "cvv": "CVV/CVC-код с обратной стороны карты",
    "expiry": "срок действия карты", "pin": "ПИН-код карты", "otp": "код из СМС", "passport": "паспортные данные",
    "snils": "СНИЛС", "inn": "ИНН", "birth": "дату рождения", "phone": "номер телефона", "email": "почту",
    "seed": "секретную фразу кошелька", "codeword": "кодовое слово",
}
ASK_ORDER = list(ASK_TEXT)

# официальные сайты поставщиков входа для кнопок «Войти через …»
OAUTH_OFFICIAL = {
    "google": ("Google", ["google.*", "googleapis.com", "gstatic.com", "withgoogle.com"]),
    "vk": ("VK", ["vk.com", "vk.ru", "vkontakte.ru", "vk.company", "mail.ru"]),
    "yandex": ("Яндекс", ["yandex.*", "ya.ru"]),
    "mailru": ("Mail.ru", ["mail.ru", "vk.com", "vk.ru"]),
    "gosuslugi": ("Госуслуги", ["gosuslugi.ru", "gov.ru"]),
    "sber": ("Сбер ID", ["sberbank.ru", "sber.ru", "sberbank.com", "sberid.ru"]),
    "tbank": ("Т-Банк", ["tbank.ru", "tinkoff.ru"]),
    "apple": ("Apple", ["apple.com", "icloud.com"]),
    "facebook": ("Facebook", ["facebook.com", "fb.com", "meta.com"]),
    "microsoft": ("Microsoft", ["microsoft.com", "live.com", "microsoftonline.com", "office.com"]),
    "telegram": ("Telegram", ["telegram.org", "t.me", "telegram.me"]),
    "ok": ("Одноклассники", ["ok.ru", "odnoklassniki.ru", "mail.ru"]),
}
# посредники входа, которыми честные сайты пользуются вместо прямой ссылки на поставщика
OAUTH_BROKERS = {"auth0.com", "okta.com", "ulogin.ru", "loginza.ru", "firebaseapp.com", "web.app", "amazoncognito.com",
                 "supabase.co", "clerk.com", "clerk.accounts.dev", "stytch.com", "onelogin.com", "gigya.com",
                 "b2clogin.com", "janrain.com", "oauth.io", "id.me", "workos.com", "kinde.com", "authgear.com"}


LOGIN_WORDS = re.compile(r"вход|войти|войдите|авториз|аккаунт|учётн|учетн|кабинет|пароль|sign ?in|log ?in|login|account|password", re.I)
OAUTH_WORDS = re.compile(r"через|с помощью|with|using|via|или|or\b", re.I)


def provider_key(p: str) -> str:
    p = (p or "").lower()
    for k, keys in (("google", ("google", "гугл")), ("vk", ("vk", "вконтакте")), ("yandex", ("яндекс", "yandex")),
                    ("mailru", ("mail",)), ("gosuslugi", ("госуслуг",)), ("sber", ("сбер",)),
                    ("tbank", ("т-банк", "тбанк", "т-id", "тid", "т id")), ("apple", ("apple",)),
                    ("facebook", ("facebook",)), ("microsoft", ("microsoft",)), ("telegram", ("telegram", "телеграм")),
                    ("ok", ("одноклассник", "ok"))):
        if any(x in p for x in keys):
            return k
    return ""


def _rd(url: str) -> str:
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return registered_domain(h, private=False) if h else ""


def analyze(page: dict, regdom: str, whitelist=frozenset(), url_verdict=None) -> dict:
    """Возвращает {'strong': [...], 'weak': [...], 'summary': {...} | None, 'codes': [...]}.
    url_verdict(url) -> {'level': ...} — нейросеть по адресу для куда ведут кнопки «Войти через …»."""
    fm = page.get("forms") if isinstance(page, dict) else None
    beh = [str(c) for c in (page.get("behaviors") or [])[:30]] if isinstance(page, dict) else []
    strong, weak, codes = [], [], []
    if not isinstance(fm, dict):
        fm = {}
    asks = [a for a in ASK_ORDER if a in set(map(str, fm.get("asks") or []))]
    fc = set(map(str, fm.get("codes") or []))
    wl = set(whitelist)

    # 1) без HTTPS
    if "http_form" in fc:
        strong.append("страница открыта без защищённого соединения (нет HTTPS), а просит пароль или данные карты: "
                      "их может подсмотреть любой в той же сети Wi-Fi или провайдер")
        codes.append("http_form")
    if "http_action" in fc:
        strong.append("форма отправляет данные по незащищённому адресу http://, хотя сама страница защищена")
        codes.append("http_action")
    # 2) что просят
    if "card_pin" in fc:
        strong.append("страница просит ПИН-код карты. Ни банк, ни магазин никогда не спрашивают ПИН-код в интернете: "
                      "с ним и данными карты снимут деньги")
        codes.append("card_pin")
    if "card_with_code" in fc:
        strong.append("на одной странице просят номер карты и код из СМС. Настоящий код подтверждения банк спрашивает "
                      "на своей отдельной странице; вместе с данными карты его просят, чтобы сразу провести списание")
        codes.append("card_with_code")
    if "seed_words" in fc:
        strong.append("страница просит секретную фразу кошелька (12–24 слова). С этой фразой любой заберёт все деньги "
                      "из кошелька; настоящие сервисы её никогда не спрашивают")
        codes.append("seed_words")
    if "hidden_autofill" in fc:
        what = ", ".join(dict.fromkeys({"cc": "карты","te": "телефона", "st": "адреса", "ad": "адреса", "po": "индекса",
                          "em": "почты", "na": "имени", "gi": "имени", "fa": "фамилии", "bd": "даты рождения"}
                         .get(str(x)[:2], str(x)) for x in (fm.get("hidden_auto") or [])[:6]))
        strong.append(f"на странице спрятаны поля ({what or 'личные данные'}): браузер сам подставит в них "
                      "сохранённые данные, и они уйдут вместе с формой незаметно для вас")
        codes.append("hidden_autofill")
    # 3) чей пароль просят: подписи формы входа с чужим брендом
    # Берём только заголовки, где явно сказано «вход / аккаунт / пароль»: «Вход в Сбербанк Онлайн», «Sign in to Google».
    ctx = " | ".join(s for s in str(fm.get("ctx") or "")[:300].split(" | ")
                     if LOGIN_WORDS.search(s) and not OAUTH_WORDS.search(s))
    if ctx and "password" in asks and regdom:
        b = foreign_brands_in_text(ctx, regdom, limit=1)
        if b:
            strong.append(f"форма входа подписана как {b[0][0]}, но сайт не {b[0][1]}: пароль от {b[0][0]} "
                          f"получит владелец {regdom}")
            codes.append("ctx_brand")
    # 4) скрипт отправляет пароль или номер карты (inject.js)
    exfil = [str(h)[:100] for h in (fm.get("exfil") or [])[:5]]
    if "cred_sent_typing" in beh:
        strong.append("скрипт страницы отправил пароль или номер карты ещё до нажатия кнопки, прямо во время ввода")
        codes.append("cred_sent_typing")
    if "cred_sent_foreign" in beh:
        bad = [h for h in exfil if h and h != regdom and h not in wl]
        if bad:
            strong.append(f"скрипт страницы тайно отправил пароль или номер карты на чужой сайт {bad[0]}")
            codes.append("cred_sent_foreign")
    if "cred_keylog" in beh:
        weak.append("скрипт отправляет запросы при каждом нажатии клавиши в поле пароля")
        codes.append("cred_keylog")
    # 4б) пункт 13: вкладка сама сменила сайт, пока была в фоне (background.js), и теперь просит пароль
    tn = str(page.get("tabnab_from") or "")[:100] if isinstance(page, dict) else ""
    if tn and tn != regdom and any(a in asks for a in ("password", "card", "otp", "pin")):
        strong.append(f"пока эта вкладка была в фоне, она сама перешла с {tn} на {regdom} и теперь просит "
                      f"{'пароль' if 'password' in asks else 'данные карты'}: так подменяют открытые вкладки (tabnabbing). "
                      f"Если хотите войти на {tn}, откройте его заново сами")
        codes.append("tabnab")
    # 5) кнопки «Войти через …»
    seen = set()
    for o in (fm.get("oauth") or [])[:6]:
        if not isinstance(o, dict):
            continue
        k = provider_key(str(o.get("p", "")))
        u = str(o.get("u", ""))[:500]
        if not k or not u.lower().startswith(("http://", "https://")):
            continue
        name, official = OAUTH_OFFICIAL[k]
        rd = _rd(u)
        if not rd or rd == regdom or _is_official(rd, official) or rd in OAUTH_BROKERS or (k, rd) in seen:
            continue
        seen.add((k, rd))
        lvl = (url_verdict(u) or {}).get("level", "safe") if url_verdict else "safe"
        how = "открывает окно" if o.get("how") == "popup" else "ведёт"
        if lvl in ("caution", "danger") or o.get("how") == "popup":
            strong.append(f"кнопка «Войти через {name}» {how} не на сайт {name}, а на {rd}"
                          + (", и этот адрес похож на фишинговый" if lvl in ("caution", "danger") else "")
                          + f": там под видом {name} попросят ваш пароль")
            codes.append("fake_oauth")
        else:
            weak.append(f"кнопка «Войти через {name}» ведёт не на сайт {name}, а на {rd}")
            codes.append("oauth_other")

    # сводка для карточки-итога и окна расширения
    summary = None
    if asks:
        dest = []
        for d in (fm.get("dest") or [])[:5]:
            if not isinstance(d, dict):
                continue
            u, how = str(d.get("u", ""))[:300], str(d.get("how", ""))
            if how == "mailto":
                dest.append({"site": u[7:].split("?")[0][:80], "kind": "mailto", "text": "на почтовый ящик (mailto)"})
                continue
            rd = _rd(u) or regdom
            secure = u.lower().startswith("https://")
            kind = "same" if rd == regdom else "other"
            text = ("на этот же сайт" if kind == "same" else f"на другой сайт {rd}") + ("" if secure else ", без шифрования")
            if not any(x["site"] == rd for x in dest):
                dest.append({"site": rd, "kind": kind, "secure": secure, "text": text})
        for h in exfil:
            if h and h != regdom and not any(x["site"] == h for x in dest):
                dest.append({"site": h, "kind": "script", "text": f"скриптом на {h}"})
        summary = {"asks": asks, "asks_text": [ASK_TEXT[a] for a in asks], "dest": dest,
                   "issues": len(strong), "sensitive": any(a in asks for a in ("password", "card", "cvv", "pin", "seed", "otp", "passport", "snils"))}
    return {"strong": strong, "weak": weak, "summary": summary, "codes": codes}


def describe(summary: dict) -> str:
    """Одна строка для «Как проверяли»: что просят и куда уходит."""
    if not summary:
        return ""
    s = "просит " + ", ".join(summary["asks_text"])
    if summary["dest"]:
        s += "; данные уходят " + ", ".join(d["text"] for d in summary["dest"][:3])
    return s
