"""Пункт 13 плана (версия 1.10): поддельные адреса из похожих букв (punycode, IDN-омографы).

Браузер показывает «аррlе.com», а настоящее имя сайта — xn--le-6kca2b.com: буквы «а», «р» здесь русские.
Нейросеть по адресу видит только xn--…, поэтому здесь отдельное правило:
  * имя раскодируется из punycode;
  * если в одной части имени смешаны латинские и русские (или греческие) буквы — «осторожно»;
  * похожие буквы приводятся к латинским (а->a, р->p, о->o ...); если получилось имя популярного
    сайта из белого списка или официальный домен бренда, а сам сайт другой — «ОПАСНО».
Чисто русские имена (сайт.рф, пример.рус) и обычные иностранные домены не трогаются.
"""
import unicodedata
from functools import lru_cache

from common.brand_guard import load_brands

# похожие на латинские буквы кириллицы и греческого
CONF = str.maketrans({
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "ѕ": "s", "і": "i", "ї": "i", "ј": "j", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ӏ": "l",
    "ɡ": "g", "ɑ": "a", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "υ": "u", "κ": "k", "ι": "i", "ε": "e",
    "χ": "x", "β": "b", "η": "n", "μ": "u", "ѵ": "v", "ԍ": "g", "ɩ": "l", "ǀ": "l", "ı": "i", "ȷ": "j",
})


def _script(ch: str) -> str:
    if ch.isascii():
        return "latin" if ch.isalpha() else ""
    try:
        n = unicodedata.name(ch)
    except ValueError:
        return "other"
    for s in ("CYRILLIC", "GREEK", "LATIN", "ARMENIAN", "CHEROKEE"):
        if n.startswith(s):
            return s.lower()
    return "other" if ch.isalpha() else ""


def decode(host: str) -> str:
    parts = []
    for p in host.split("."):
        if p.startswith("xn--"):
            try:
                p = p.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass        # не раскодировалось: оставляем как есть
        parts.append(p)
    return ".".join(parts)


@lru_cache(maxsize=1)
def _official():
    out = {}
    for brand, b in load_brands().items():
        for o in b["official"]:
            if not o.endswith(".*"):
                out[o] = brand
    return out


def check(host: str, regdom: str, whitelist=frozenset()) -> dict:
    """None или {'level': 'caution'|'danger', 'why': ..., 'shown': ..., 'looks_like': ...}."""
    host = (host or "").lower()
    if "xn--" not in host:
        return None
    shown = decode(host)
    if shown == host:
        return None
    labels = shown.split(".")
    # опасно только смешение латиницы с кириллицей или греческим: их буквы неотличимы на вид.
    # Латиница рядом с иероглифами или хангылем (攻略wiki.com) — обычное дело для азиатских сайтов.
    mixed = any("latin" in (s := {_script(c) for c in lab}) and (s & {"cyrillic", "greek"}) for lab in labels)
    skel = ".".join(lab.translate(CONF) for lab in labels)
    looks = None
    if skel.isascii():
        cand = skel.split(".")
        for k in range(len(cand) - 1):
            d = ".".join(cand[k:])
            if (d in whitelist or d in _official()) and d != regdom:
                looks = d
                break
    if looks:
        return {"level": "danger", "shown": shown, "looks_like": looks,
                "why": f"адрес написан похожими буквами другого алфавита и выглядит как {looks}, но это другой сайт "
                       f"(настоящее имя {host}): так подделывают адреса известных сайтов"}
    if mixed:
        return {"level": "caution", "shown": shown, "looks_like": None,
                "why": f"в имени сайта «{shown}» смешаны латинские и русские (или греческие) буквы — "
                       f"так делают поддельные адреса; настоящее имя сайта {host}"}
    return None
