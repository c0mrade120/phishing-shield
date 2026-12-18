"""Единая оценка риска 0–100 (пункт 6 плана, версия 1.8).

Каждая проверка (нейросеть по адресу, по странице, по тексту письма, проверка отправителя, ссылки,
списки, правила) переводится в риск 0–100 по своим рабочим порогам, чтобы числа разных моделей
стали сравнимыми:

    модель:  0 … серая зона -> 0 … 40,   серая зона … порог ОПАСНО -> 40 … 70,
             порог ОПАСНО … строгий порог -> 70 … 90,   строгий … 1 -> 90 … 100

Итог: наибольший риск + 8 баллов за каждый другой сигнал >= 40 (несколько независимых признаков
опаснее одного), не больше 100. Шкала совпадает с уровнями вердикта:
    0–24 безопасно, 25–39 внимание / спам, 40–69 осторожно, 70–100 ОПАСНО.
Уровень по-прежнему выбирает логика сервиса (её пороги подобраны по замерам); если итоговое число
выходит за полосу уровня, оно прижимается к границе полосы, а расхождение замеряется отдельно
(scripts/47_eval_risk.py).
"""

BANDS = {"safe": (0, 24), "notice": (25, 39), "spam": (25, 39), "caution": (40, 69), "danger": (70, 100)}
BONUS = 8


def anchor(p: float, grey: float, thr: float, strict: float = None) -> float:
    """Вероятность модели -> риск 0–100 по её порогам."""
    p = min(max(float(p), 0.0), 1.0)
    strict = strict if strict and strict > thr else min(1.0, thr + (1 - thr) * 0.8)
    pts = [(0.0, 0.0), (grey, 40.0), (thr, 70.0), (strict, 90.0), (1.0, 100.0)]
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        if p <= x1:
            return y0 if x1 <= x0 else y0 + (y1 - y0) * (p - x0) / (x1 - x0)
    return 100.0


def combine(parts: list) -> int:
    """parts: [{"id", "title", "risk"}] -> итоговый риск 0–100 до согласования с уровнем."""
    vals = sorted((float(p["risk"]) for p in parts), reverse=True)
    if not vals:
        return 0
    return int(round(min(100.0, vals[0] + BONUS * sum(v >= 40 for v in vals[1:]))))


def fit(risk: int, level: str) -> int:
    lo, hi = BANDS.get(level, (0, 100))
    return int(min(max(risk, lo), hi))


LEVEL_NAME = {"safe": "безопасно", "notice": "внимание", "spam": "спам", "caution": "осторожно", "danger": "ОПАСНО"}


def explain_level(r: dict) -> str:
    """Почему такой уровень (пункт 7 плана): решающий сигнал, дополнительные и итоговое число."""
    parts = [p for p in r["risk_parts"] if p["risk"] > 0]
    head = f"Уровень «{LEVEL_NAME.get(r['level'], r['level'])}», риск {r['risk']} из 100."
    if not parts:
        return head + " Ни одна проверка не нашла признаков угрозы."
    main, rest = parts[0], [p for p in parts[1:] if p["risk"] >= 25]
    if r["level"] == "safe":
        return head + f" Самый сильный сигнал слабый: {main['title'].lower()} — {main['risk']}."
    s = head + f" Решающий сигнал: {main['title'].lower()} — {main['risk']}."
    if rest:
        s += " Дополнительно: " + ", ".join(f"{p['title'].lower()} — {p['risk']}" for p in rest[:3]) + "."
    if r["risk_raw"] != r["risk"]:
        s += (" Уровень поднят правилом сильнее, чем оценка нейросетей." if r["risk_raw"] < r["risk"]
              else " Уровень ограничен: этот сигнал сам по себе не даёт блокировку.")
    return s


def attach(r: dict, parts: list) -> dict:
    """Добавляет в ответ сервиса risk (0–100), risk_raw (до согласования), risk_parts и verdict_explain."""
    parts = [{**p, "risk": int(round(p["risk"]))} for p in parts]
    raw = combine(parts)
    r["risk_raw"] = raw
    r["risk"] = fit(raw, r["level"])
    r["risk_parts"] = sorted(parts, key=lambda p: -p["risk"])
    r["verdict_explain"] = explain_level(r)
    return r
