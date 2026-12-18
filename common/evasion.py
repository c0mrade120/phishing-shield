"""Обходные приёмы фишеров для обучения и проверки модели адресов (шаг 40).

Приёмы (technique):
  digit_swap      цифры вместо похожих букв: paypa1.com, g0suslugi.ru, sb3rbank-online.ru
  cyrillic        кириллические буквы в латинском имени (pаypal.com с русской «а») — после
                  нормализации это punycode xn--…, как адрес видит браузер
  long_subdomain  настоящий домен бренда в начале длинного имени: paypal.com.secure-id.k7rt.top
  combo           бренд + слова-приманки в своём домене: sberbank-bonus.online, verify-apple.site
Бренды и официальные домены — из models/url_v2_brands.json. Слова-приманки для обучения и теста разные,
бренды делит шаг 40 (часть брендов только в тесте), чтобы тест проверял обобщение, а не память.
"""
import random
import re

from common.brand_guard import load_brands

DIG = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5", "t": "7", "b": "8", "g": "9"}
CYR = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х", "y": "у", "i": "і", "k": "к", "h": "һ",
       "s": "ѕ", "j": "ј"}
WORDS_TRAIN = ["secure", "login", "verify", "account", "update", "support", "service", "online", "client",
               "bonus", "wallet", "confirm", "access", "my", "cabinet", "safety", "check", "mobile", "billing",
               "payment", "auth"]
WORDS_TEST = ["portal", "id", "help", "center", "web", "app", "lk", "user", "info", "pay", "signin", "protect",
              "unlock", "recovery", "gift", "vozvrat", "vyplata", "dostavka", "prize", "office"]
TLDS = ["com", "net", "org", "ru", "online", "site", "top", "xyz", "info", "shop", "live", "app", "icu", "click",
        "pro", "store", "su", "cc", "link", "vip", "buzz", "fun", "website", "co", "io", "me"]
PHISH_PATHS = ["/login", "/signin", "/verify", "/account/update", "/secure/login.php", "/auth?session={tok}",
               "/wp-content/{w}/index.html", "/{tok}/", "/lk", "/payment/confirm", "/id/confirm", "/bonus",
               "/index.php?{w}={tok}", "/{w}/{w2}.html", "/cabinet/", "/webscr?cmd=_login", "/sign-in?ref={num}"]
LEGIT_PATHS = ["/login", "/account", "/help", "/ru/", "/business", "/cards/credit", "/support/contact",
               "/auth?client_id={tok}", "/news/{num}", "/signin?next=%2fhome", "/personal/", "/about", "/app",
               "/promo/{w}", "/search?q={w}"]
LEGIT_HOSTS = ["{d}", "id.{d}", "online.{d}", "m.{d}", "my.{d}", "login.{d}", "help.{d}", "{d}"]


def _clean(dom):
    return dom.lower().replace(".*", ".com").strip(".")


def brand_targets():
    """{бренд: [(метка, официальный домен), …]} для доменов с меткой не короче 4 букв."""
    out = {}
    for brand, b in load_brands().items():
        ts = []
        for o in b["official"]:
            dom = _clean(o)
            if "." not in dom or "/" in dom:
                continue
            label = dom.split(".")[0]
            if len(label) >= 4 and re.fullmatch(r"[a-z0-9-]+", label):
                ts.append((label, dom))
        if ts:
            out[brand] = ts
    return out


def _tok(rnd, a=12, b=40):
    return "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rnd.randint(a, b)))


def _swap(label, table, rnd, k):
    pos = [i for i, ch in enumerate(label) if ch in table]
    if not pos:
        return None
    s = list(label)
    for i in rnd.sample(pos, min(k, len(pos))):
        s[i] = table[s[i]]
    return "".join(s)


def _attacker(rnd, words):
    r = rnd.random()
    if r < 0.4:
        return _tok(rnd, 5, 10)
    if r < 0.7:
        return rnd.choice(words) + str(rnd.randint(1, 999))
    return rnd.choice(words) + "-" + rnd.choice(words)


def one(label, dom, technique, words, rnd):
    w1, w2 = rnd.choice(words), rnd.choice(words)
    tld = rnd.choice(TLDS + [dom.split(".", 1)[1]] * 4)
    if technique == "digit_swap":
        lab = _swap(label, DIG, rnd, rnd.choice([1, 1, 2]))
        if not lab:
            return None
        host = rnd.choice([f"{lab}.{tld}", f"{lab}-{w1}.{tld}", f"{w1}-{lab}.{tld}", f"{lab}.{dom.split('.', 1)[1]}"])
    elif technique == "cyrillic":
        lab = _swap(label, CYR, rnd, rnd.choice([1, 1, 2]))
        if not lab:
            return None
        host = rnd.choice([f"{lab}.{dom.split('.', 1)[1]}", f"{lab}.{tld}", f"{lab}-{w1}.{tld}"])
    elif technique == "long_subdomain":
        att = _attacker(rnd, words)
        host = rnd.choice([f"{dom}.{w1}-{w2}.{att}.{tld}", f"{label}.{w1}.{w2}.{att}.{tld}",
                           f"{w1}.{dom}-{w2}.{att}.{tld}", f"{label}-{w1}.{dom}.{att}.{tld}",
                           f"{w1}.{label}.{w2}.{_tok(rnd, 4, 8)}.{att}.{tld}"])
    else:  # combo
        num = rnd.randint(1, 2026)
        host = rnd.choice([f"{label}-{w1}.{tld}", f"{w1}-{label}.{tld}", f"{label}{w1}{num}.{tld}",
                           f"{label}-{w1}-{w2}.{tld}", f"{w1}{label}.{tld}"])
    path = ""
    if rnd.random() < 0.75:
        path = rnd.choice(PHISH_PATHS).format(tok=_tok(rnd), w=w1, w2=w2, num=rnd.randint(1, 10 ** 7))
    return rnd.choice(["https://", "http://"]) + host + path


def generate(brands, train, test_brands, n, rnd):
    import pandas as pd
    names = sorted(b for b in brands if (b in test_brands) != train)
    words = WORDS_TRAIN if train else WORDS_TEST
    techs = ["digit_swap", "cyrillic", "long_subdomain", "combo"]
    rows, tries = [], 0
    while len(rows) < n and tries < n * 5:
        tries += 1
        b = rnd.choice(names)
        label, dom = rnd.choice(brands[b])
        t = techs[len(rows) % len(techs)]
        u = one(label, dom, t, words, rnd)
        if u:
            rows.append({"url": u, "technique": t, "brand": b})
    d = pd.DataFrame(rows)
    from common.url_utils import normalize_url
    d["url"] = d["url"].map(normalize_url)
    return d.drop_duplicates("url")


RU_WORDS = ("магазин цветы ремонт строй мебель окна двери такси доставка школа детсад клиника стоматология юрист "
            "авто шины пицца суши кафе отель туры билеты недвижимость квартиры дом дача сантехника электрик ветклиника "
            "фото студия красота салон фитнес спорт книги игрушки одежда обувь подарки праздник свадьба торт пекарня "
            "молоко мясо рыба овощи фрукты здоровье массаж йога танцы музыка курсы репетитор перевод бухгалтер город "
            "москва казань новосибирск екатеринбург краснодар сочи крым урал сибирь байкал лес река море горы север "
            "юг завод техника станки металл бетон кирпич кровля забор баня печи камины сад огород семена тепличка "
            "пчела мёд чай кофе вино сыр хлеб кухня шторы ковры свет газ вода тепло стекло зеркала часы ключи замки "
            "охрана уборка химчистка прачечная швейная ателье ткани пряжа рукоделие картины галерея музей театр кино "
            "газета журнал новости радио история наука школьник студент вуз колледж лицей библиотека архив форум "
            "клуб община приход храм собор монастырь паломник туризм поход рыбалка охота собаки кошки корм зоомагазин").split()
RU_TLDS = ["рф", "рф", "рф", "рус", "онлайн", "сайт", "москва", "дети"]
RU_LURE_TRAIN = ["бонус", "выплата", "кабинет", "вход", "акция", "приз", "проверка"]
RU_LURE_TEST = ["возврат", "компенсация", "подтверждение", "розыгрыш", "поддержка", "подарок"]


def brand_cyr_keywords():
    """{бренд: [кириллические ключевые слова от 5 букв]} — для фишинговых доменов вида сбербанк-бонус.рф."""
    out = {}
    for brand, b in load_brands().items():
        kw = [k for k in b.get("keywords", []) if re.fullmatch(r"[а-яё]{5,}", k)]
        if kw:
            out[brand] = kw
    return out


def ru_legit_domains(n, rnd, words=None):
    """Чистые домены целиком по-русски (мебель-казань.рф): у настоящих IDN-сайтов всё имя на одном алфавите,
    а у подделок кириллица подмешана в латинское имя бренда."""
    words = words or RU_WORDS
    out = set()
    while len(out) < n:
        k = rnd.choice([1, 2, 2, 3])
        lab = rnd.choice(["-", ""]).join(rnd.sample(words, k))
        if rnd.random() < 0.15:
            lab += str(rnd.randint(1, 99))
        host = f"{lab}.{rnd.choice(RU_TLDS)}"
        p = rnd.choice(["", "", "/", "/контакты", "/catalog", "/о-нас", "/price", "/news/" + str(rnd.randint(1, 999))])
        out.add("https://" + host + p)
    return sorted(out)


def ru_phish_domains(n, rnd, brands_kw, lure):
    out = set()
    names = sorted(brands_kw)
    while len(out) < n and names:
        kw = rnd.choice(brands_kw[rnd.choice(names)])
        w = rnd.choice(lure)
        lab = rnd.choice([f"{kw}-{w}", f"{w}-{kw}", f"{kw}{w}", f"{kw}-{w}-{rnd.randint(1, 2026)}"])
        p = rnd.choice(["", "/вход", "/login", "/lk", "/получить", "/form.php", "/?id=" + str(rnd.randint(1, 10 ** 6))])
        out.add("https://" + f"{lab}.{rnd.choice(RU_TLDS)}" + p)
    return sorted(out)


DEEP_SUBS = ["api", "v2", "eu-west-1", "static", "cdn", "mail", "corp", "en", "m", "docs", "dev", "staging", "app",
             "shop", "img", "media", "files", "status", "support", "portal", "intranet", "vpn", "www2", "us", "ru",
             "msk", "spb", "edu", "lib", "store", "eu", "s3", "prod", "test", "beta", "admin", "blog", "news", "help"]


def legit_deep(domains, rnd, per=1):
    """Глубокие поддомены настоящих сайтов (api.v2.eu-west-1.example.com/…): длинное имя само по себе не фишинг."""
    out = []
    for d in domains:
        for _ in range(per):
            subs = ".".join(rnd.sample(DEEP_SUBS, rnd.choice([2, 3, 3, 4])))
            p = rnd.choice(["", "/", "/index.html", "/v1/status", "/docs/" + rnd.choice(DEEP_SUBS), "/login"])
            out.append(f"https://{subs}.{d}{p}")
    return out


def official_with_paths(brands, keep, rnd, per_domain=6):
    out = []
    for b, ts in sorted(brands.items()):
        if not keep(b):
            continue
        for _, dom in ts:
            for _ in range(per_domain):
                h = rnd.choice(LEGIT_HOSTS).format(d=dom)
                p = rnd.choice(LEGIT_PATHS + [""]).format(tok=_tok(rnd), w=rnd.choice(WORDS_TRAIN), num=rnd.randint(1, 99999))
                out.append("https://" + h + p)
    return list(dict.fromkeys(out))
