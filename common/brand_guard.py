"""«Жёлтый» уровень: бренд упоминается в URL, но сайт не официальный.

Это не модель, а правило по справочнику models/url_v2_brands.json. Модель на такие случаи
не переобучаем: обзорники, новости и справочники о банках — легитимные сайты, и метка
«фишинг» дала бы массовые ложные тревоги. Правило только предупреждает: «не вводите здесь
логин, пароль и данные карты».
"""
import json
import re
from functools import lru_cache
from urllib.parse import unquote

from common.paths import MODELS

TOKEN_RE = re.compile(r"[^a-z0-9а-яё]+")


@lru_cache(maxsize=1)
def load_brands():
    data = json.loads((MODELS / "url_v2_brands.json").read_text(encoding="utf-8"))
    return data["brands"]


def _is_official(regdom: str, official: list) -> bool:
    for o in official:
        if o.endswith(".*"):                       # google.* — любая доменная зона
            if regdom.split(".")[0] == o[:-2]:
                return True
        elif regdom == o or regdom.endswith("." + o):
            return True
    return False


def _kw_hit(kw: str, text: str, tokens: list, tokset: set) -> bool:
    if kw.startswith("="):                 # «=revolut»: только точный токен
        return kw[1:] in tokset
    if "." in kw:                          # «ok.ru»: целиком, но не внутри book.ru или gmail.ru
        return re.search(r"(?<![a-z0-9а-яё-])" + re.escape(kw) + r"(?![a-z0-9а-яё])", text) is not None
    if len(kw) >= 6:
        return any(kw in t for t in tokens)
    return kw in tokset


def foreign_brands_in_text(text: str, regdom: str, limit: int = 3) -> list:
    """Бренды, упомянутые в тексте страницы (заголовок, логотип, иконка), для которых
    regdom не является официальным сайтом. Используется проверкой страницы."""
    text = (text or "").lower()
    tokens = [t for t in TOKEN_RE.split(text) if t]
    tokset = set(tokens)
    out = []
    for brand, b in load_brands().items():
        if any(_kw_hit(kw, text, tokens, tokset) for kw in b["keywords"]):
            if _is_official(regdom, b["official"]):
                return []          # страница сама принадлежит одному из упомянутых брендов
            out.append((brand, b["official"][0].replace(".*", ".com")))
    return out[:limit]


def brand_mention(norm_url: str, regdom: str):
    """Возвращает (бренд, официальный домен) если бренд упомянут на чужом сайте, иначе None."""
    text = unquote(norm_url).lower()
    # зону (суффикс) не учитываем: «.ru» и т.п. не должны совпадать с ключевыми словами
    tokens = [t for t in TOKEN_RE.split(text) if t]
    tokset = set(tokens)
    for brand, b in load_brands().items():
        hit = any(_kw_hit(kw, text, tokens, tokset) for kw in b["keywords"])
        if hit and not _is_official(regdom, b["official"]):
            # бренд в самом зарегистрированном домене (sber-bonus.ru) опаснее, чем в пути обзорника
            label = regdom.split(".")[0]
            in_domain = any((k.lstrip("=") in label) if len(k.lstrip("=")) >= 4 else
                            (k in TOKEN_RE.split(label)) for k in b["keywords"] if "." not in k)
            return brand, b["official"][0].replace(".*", ".com"), in_domain
    return None
