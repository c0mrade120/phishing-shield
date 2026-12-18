"""Подделки известных доменов: опечатки и похожие символы (serbank.ru, sb3rbank.ru, g0suslugi.ru).

Стресс-испытание (scripts/24_stress_test.py) показало, что нейросеть по адресу пропускает почти все
такие подделки: «serbank.ru» для неё выглядит как обычный короткий домен. Поэтому здесь простое
правило: имя домена сравнивается с официальными доменами брендов из models/url_v2_brands.json.
  * сначала похожие символы приводятся к одному виду (0->o, 1->l, 3->e, 4->a, 5->s, rn->m, vv->w);
  * затем считается расстояние Дамерау-Левенштейна (вставка, удаление, замена, перестановка соседних);
  * подделкой считается расстояние 1 (для имён от 9 букв до 2), если домен не официальный.
Короткие имена (меньше 5 букв: vk, mts, vtb) не проверяются: у них слишком много честных соседей.
"""
from functools import lru_cache

from common.brand_guard import load_brands

HOMO = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"),
        ("8", "b"), ("i", "l")]


# Официальные имена-обычные слова: к ним на одну букву близко много честных сайтов (video.hu и mvideo.ru,
# hoffice и office.com). Для них ловим только замену похожими символами.
GENERIC = {"office", "mvideo", "magnit", "online", "cloud", "pochta", "skype", "trello", "notion", "kuper"}


def skeleton(s: str) -> str:
    s = s.lower().replace("-", "")
    for a, b in HOMO:
        s = s.replace(a, b)
    return s


def dl_distance(a: str, b: str, limit: int = 3) -> int:
    """Расстояние Дамерау-Левенштейна (с перестановкой соседних символов)."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@lru_cache(maxsize=1)
def _targets():
    out = {}
    for brand, b in load_brands().items():
        for o in b["official"]:
            dom = o.replace(".*", ".com")
            if "." not in dom:
                continue
            label = dom.split(".")[0]
            if len(label) >= 5 and label not in out:
                out[label] = (brand, dom)
    return out


def _official_labels():
    return set(_targets())


@lru_cache(maxsize=1)
def _official_domains():
    return {o.replace(".*", ".com").lower() for b in load_brands().values() for o in b["official"]}


def lookalike(regdom: str):
    """(бренд, официальный домен, пояснение) если regdom похож на официальный домен бренда, иначе None."""
    if not regdom or "." not in regdom:
        return None
    label = regdom.split(".")[0].lower()
    if len(label) < 4 or label in _official_labels() or regdom.lower() in _official_domains():
        return None
    sk = skeleton(label)
    best = None
    for off, (brand, dom) in _targets().items():
        if abs(len(off) - len(label)) > 2:
            continue
        osk = skeleton(off)
        if sk == osk:
            d, how = 0, "буквы заменены похожими символами"
        else:
            # одна опечатка — только для имён от 6 букв (apples.com — не подделка apple.com)
            # две опечатки — только для длинных имён (mironline/mcponline, gosuslugi/gosuslugi71 давали ложные)
            limit = 2 if len(off) >= 10 else 1 if len(off) >= 6 else 0
            if off in GENERIC:
                limit = 0
            d = dl_distance(label, off)
            if d > limit:
                continue
            how = "отличается на одну букву" if d == 1 else f"отличается на {d} буквы"
        if best is None or d < best[0]:
            best = (d, brand, dom, how)
    if not best:
        return None
    _, brand, dom, how = best
    return brand, dom, f"домен {regdom} похож на {dom} ({brand}): {how}"
