"""Объяснение решения модели адресов: какие части адреса подняли подозрение и почему.

Модель (CNN по символам) не умеет сама сказать, на что она смотрела. Поэтому используется
метод «закрытия частей» (occlusion): адрес делится на части (поддомены, имя домена, зона,
сегменты пути, параметры), каждая часть по очереди убирается или заменяется нейтральной,
и модель оценивает изменённый адрес. Чем сильнее падает уверенность без части, тем больше
эта часть повлияла на решение. Уверенность считается в логитах (разность выходов модели),
потому что вероятность у явного фишинга «упирается» в 100 % и разницу не видно.

К каждой важной части добавляются факты из обучающей выборки (models/url_v2_explain_stats.json,
шаг 23): сколько раз такое слово или такая доменная зона встречались в фишинговых и в обычных
адресах обучения. Это не причина решения модели, а объяснение для человека, почему модель
могла выучить такую связь.
"""
import json
import math
import re
from functools import lru_cache

import numpy as np

from common.brand_guard import load_brands, _is_official
from common.paths import MODELS
from common.url_features_v2 import _EXTRACT_ICANN, host_of, registered_domain
from common.url_v2 import encode
from common import url_verdict as uv

TOKEN_RE = re.compile(r"[^a-z0-9]+")
KIND = {"sub": "поддомен", "name": "имя домена", "tld": "доменная зона", "path": "путь", "query": "параметр"}


@lru_cache(maxsize=1)
def _stats():
    try:
        return json.loads((MODELS / "url_v2_explain_stats.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def margins(norm_urls):
    """Логит фишинга (z1 - z0) для списка нормализованных адресов."""
    feed = {"input_ids": encode(norm_urls)}
    if "feats" in uv.IN:
        from common.url_v2 import features
        n = uv.MCFG["feature_norm"]
        feed["feats"] = ((np.log1p(np.maximum(features(norm_urls), 0)) - np.array(n["mean"]))
                         / np.array(n["std"])).astype(np.float32)
    z = uv.SESS.run(None, feed)[0]
    return (z[:, 1] - z[:, 0]).astype(float)


def _p(m):
    return 1 / (1 + math.exp(-max(min(m, 50), -50)))


def split_parts(norm: str):
    """[(kind, текст части, адрес без этой части)]."""
    host, sep, rest = norm.partition("/")
    path, _, query = rest.partition("?")
    host_only = host.split(":")[0]
    ex = _EXTRACT_ICANN(host_only)
    subs = [s for s in ex.subdomain.split(".") if s] if ex.subdomain else []
    tail = ("/" + rest) if sep else ""
    parts = []
    for i, s in enumerate(subs):
        h = ".".join(subs[:i] + subs[i + 1:] + [ex.domain, ex.suffix])
        parts.append(("sub", s, h + tail))
    if ex.domain:
        parts.append(("name", ex.domain, ".".join(subs + ["site", ex.suffix]) + tail))
    if ex.suffix and ex.suffix != "com":
        parts.append(("tld", "." + ex.suffix, ".".join(subs + [ex.domain, "com"]) + tail))
    segs = [s for s in path.split("/")]
    for i, s in enumerate(segs):
        if not s:
            continue
        p2 = "/".join(segs[:i] + segs[i + 1:])
        u = host + ("/" + p2 if p2 else "") + ("?" + query if query else "")
        parts.append(("path", "/" + s, u))
    qs = [q for q in query.split("&") if q]
    for i, q in enumerate(qs):
        q2 = "&".join(qs[:i] + qs[i + 1:])
        parts.append(("query", q, host + ("/" + path if path else "") + ("?" + q2 if q2 else "")))
    return parts[:24]


def _pct(p):
    s = "99,9" if p >= 0.999 else f"{p * 100:.1f}".replace(".", ",")
    return ("более " + s if s == "99,9" else s) + " %"


def _fmt(n):
    return f"{n:,}".replace(",", " ")


def hints_for(kind, text, regdom):
    """Факты о части адреса из обучающей выборки и простые наблюдения."""
    st = _stats()
    out = []
    low = text.lower().lstrip("/.")
    if kind == "tld" and st:
        a, b = st["tlds"].get(low, [0, 0])
        if a + b and a / (a + b) >= 0.7:
            out.append(f"в обучении {round(100 * a / (a + b))} % адресов в зоне .{low} были фишинговыми "
                       f"({_fmt(a)} из {_fmt(a + b)})")
        return out
    if st:
        best = []
        for t in set(TOKEN_RE.split(low)):
            if len(t) < 3 or t not in st["tokens"]:
                continue
            a, b = st["tokens"][t]
            share = a / (a + b)
            if share >= 0.8 and a >= 50:
                best.append((share, a, b, t))
        for share, a, b, t in sorted(best, reverse=True)[:2]:
            out.append(f"слово «{t}» было в {_fmt(a)} фишинговых адресах обучения и только в {_fmt(b)} обычных")
    for name, br in load_brands().items():
        kws = [k.lstrip("=") for k in br["keywords"] if "." not in k and len(k.lstrip("=")) >= 4]
        if any(k in low for k in kws) and not _is_official(regdom, br["official"]):
            out.append(f"название бренда {name} на чужом сайте")
            break
    if kind in ("sub", "name"):
        if low.count("-") >= 2:
            out.append("много дефисов: так склеивают слова вроде secure-login-bank")
        digits = sum(c.isdigit() for c in low)
        if len(low) >= 8 and digits >= 4:
            out.append("много цифр в имени")
        if len(low) >= 20:
            out.append(f"очень длинное имя ({len(low)} символов)")
        if low.startswith("xn--"):
            out.append("имя в punycode: возможна подмена букв похожими (сбер с латинской «с»)")
    if kind in ("path", "query"):
        if re.search(r"[0-9a-f]{16,}", low) or (len(low) >= 24 and sum(c.isdigit() for c in low) >= 6):
            out.append("длинная случайная строка: так помечают одноразовые ссылки рассылок")
        if re.search(r"\.(php|aspx?)$", low):
            out.append("служебный файл сценария, частый в наборах для фишинга")
        if "@" in low or "%40" in low:
            out.append("в адресе есть e-mail: ссылка подписана под получателя")
    return out


def explain(url: str, top: int = 3) -> dict:
    norm = uv.normalize_url(url)
    regdom = registered_domain(host_of(norm), private=False)
    parts = split_parts(norm)
    if not parts:
        return {}
    m = margins([norm] + [p[2] for p in parts])
    base, rest = m[0], m[1:]
    effects = []
    for (kind, text, variant), mv in zip(parts, rest):
        effects.append({"kind": kind, "kind_text": KIND[kind], "text": text[:80], "effect": round(base - mv, 2),
                        "p_without": round(_p(mv), 4)})
    effects.sort(key=lambda e: -e["effect"])
    raising = [e for e in effects if e["effect"] > 0.5][:top]
    # если ни одна часть в одиночку не меняет решение, проверяем две главные вместе
    combo = None
    if len(raising) >= 2:
        a, b = raising[0], raising[1]
        pa = next(p for p in parts if p[0] == a["kind"] and p[1][:80] == a["text"])
        pb = next(p for p in parts if p[0] == b["kind"] and p[1][:80] == b["text"])
        if pa is not pb:
            v = norm
            for kind, text, variant in (pa, pb):
                v = variant if v == norm else _drop(v, kind, text)
            combo = round(_p(float(margins([v])[0])), 4)
    for e in raising:
        e["hints"] = hints_for(e["kind"], e["text"], regdom)
    p0 = _p(base)
    if raising:
        e = raising[0]
        if e["p_without"] < uv.THR:
            then = ("и модель сочла бы адрес безопасным" if e["p_without"] < uv.GREY
                    else "и вместо блокировки было бы только предупреждение «Осторожно»")
            summary = (f"Решение держится в основном на части «{e['text']}» ({e['kind_text']}): без неё "
                       f"вероятность фишинга была бы {_pct(e['p_without'])} вместо {_pct(p0)}, {then}.")
        else:
            summary = f"Сильнее всего на решение повлияла часть «{e['text']}» ({e['kind_text']}), "
            if combo is not None and combo < uv.THR:
                b = raising[1]
                summary += (f"но решает она только вместе с «{b['text']}»: без обеих вероятность "
                            f"была бы {_pct(combo)}.")
            else:
                summary += ("но подозрение складывается из всего адреса: даже без двух главных частей "
                            f"вероятность {_pct(combo if combo is not None else e['p_without'])}.")
    else:
        summary = "Подозрение распределено по всему адресу: ни одна часть отдельно не решает."
    return {"p": round(p0, 4), "summary": summary, "parts": raising, "all": effects[:12], "pair_p": combo}


def _drop(norm, kind, text):
    for k, t, v in split_parts(norm):
        if k == kind and t == text:
            return v
    return norm
