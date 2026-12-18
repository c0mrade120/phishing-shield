"""Итоговый вердикт по URL: белый список + модель v2 + правило брендов.

Уровни:
  safe     — безопасно (белый список или модель не видит признаков фишинга)
  notice   — ВНИМАНИЕ: упоминается бренд, но это не его официальный сайт
  caution  — осторожно: серая зона модели (GREY <= p < threshold)
  danger   — ОПАСНО: p >= threshold
"""
import json
import re

import numpy as np
import onnxruntime as ort

from common.brand_guard import _is_official, brand_mention, load_brands
from common.typosquat import lookalike
from common.paths import MODELS
from common.url_features_v2 import host_of, registered_domain
from common.url_utils import normalize_url
from common.url_v2 import encode, features

CFG = json.loads((MODELS / "url_v2_extension_config.json").read_text(encoding="utf-8"))
MCFG = json.loads((MODELS / CFG["model_config"]).read_text(encoding="utf-8"))
SESS = ort.InferenceSession(str(MODELS / CFG["model_file"]), providers=["CPUExecutionProvider"])
IN = {i.name for i in SESS.get_inputs()}
WL = set((MODELS / CFG["whitelist_file"]).read_text(encoding="utf-8").split())
HOSTING = set((MODELS / CFG["hosting_exceptions_file"]).read_text(encoding="utf-8").split())
THR, THR_STRICT = CFG["threshold"], CFG["threshold_strict"]
GREY = CFG.get("threshold_grey", 0.9)
# Облачные хранилища и офисные сервисы крупных компаний (версия 1.3). Модель адресов видела на них
# только фишинг и блокировала любые ссылки на Диск и Документы; конструкторы сайтов (sites.google.com,
# github.io, weebly) сюда НЕ входят: там размещают целые поддельные страницы.
CLOUD_UI = {
    "drive.google.com", "docs.google.com", "forms.google.com", "calendar.google.com", "meet.google.com",
    "photos.google.com", "colab.research.google.com", "drive.usercontent.google.com",
    "disk.yandex.ru", "disk.yandex.com", "docs.yandex.ru", "360.yandex.ru", "forms.yandex.ru",
    "cloud.mail.ru", "disk.mail.ru", "onedrive.live.com", "1drv.ms", "dropbox.com", "paper.dropbox.com",
    "icloud.com", "mega.nz", "we.tl", "wetransfer.com", "figma.com", "notion.so", "miro.com",
    "canva.com", "trello.com", "airtable.com",
}
LEVEL_TEXT = {"safe": "безопасно", "notice": "ВНИМАНИЕ", "caution": "осторожно", "danger": "ОПАСНО"}


def model_proba(norm_urls, batch=512):
    out = []
    for i in range(0, len(norm_urls), batch):
        part = norm_urls[i:i + batch]
        feed = {"input_ids": encode(part)}
        if "feats" in IN:
            n = MCFG["feature_norm"]
            feed["feats"] = ((np.log1p(np.maximum(features(part), 0)) - np.array(n["mean"]))
                             / np.array(n["std"])).astype(np.float32)
        z = SESS.run(None, feed)[0]
        out.append(np.exp(z[:, 1]) / np.exp(z).sum(1))
    return np.concatenate(out) if out else np.zeros(0)


# Адрес, встроенный в путь или параметры другого адреса: https://…, https:/…, https%3a%2f%2f…
EMBED_RE = re.compile(r"(?:https?:/{1,2}|https?%3a%2f%2f|https?%253a%252f%252f)(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)")


def embedded_site(norm: str):
    """Для адреса на хостинге: (зарегистрированный домен встроенного адреса, известен ли он) или None.
    «Известен» — домен из белого списка или официальный домен бренда из url_v2_brands.json."""
    rest = norm.split("/", 1)[1] if "/" in norm else ""
    m = EMBED_RE.search(rest)
    if not m:
        return None
    reg = registered_domain(m.group(1), private=False)
    own = registered_domain(host_of(norm), private=False)
    if not reg or "." not in reg or reg == own or reg in HOSTING:   # ссылка на себя или на ту же платформу
        return None
    known = reg in WL or any(_is_official(reg, b["official"]) for b in load_brands().values())
    return reg, known


def verdict(url: str, p: float = None, norm: str = None) -> dict:
    norm = norm or normalize_url(url)
    host = host_of(norm)
    regdom = registered_domain(host, private=False)
    if regdom in WL and host not in HOSTING:
        return {"level": "safe", "p": 0.0, "why": "популярный сайт из белого списка"}
    if host in CLOUD_UI:
        # Диск, Документы, облака: фишинг и обычные файлы имеют одинаковые адреса, по адресу судить
        # нельзя. Такие страницы ловят списки известного фишинга и проверка содержимого страницы.
        return {"level": "safe", "p": 0.0, "cloud": True,
                "why": "облачный сервис: по адресу судить нельзя, проверяются списки и содержимое страницы"}
    if p is None:
        p = float(model_proba([norm])[0])
    hosting = regdom in HOSTING or host in HOSTING
    if p >= THR:
        why = "очень похоже на фишинг" if p >= THR_STRICT else "вероятно фишинг"
        return {"level": "danger", "p": p, "why": why}
    emb = embedded_site(norm) if hosting else None
    if emb:
        # прокси на хостинге со встроенным чужим адресом (workers.dev/https://www.wellsfargo…): так
        # фишеры показывают настоящий сайт через свой адрес и перехватывают ввод
        emb_reg, known = emb
        if known:
            return {"level": "danger", "p": p, "proxy": emb_reg,
                    "why": f"чужой сайт ({emb_reg}) открыт через прокси-адрес на хостинге. "
                           f"Не вводите здесь логин, пароль и данные карты"}
        if p < GREY:
            return {"level": "caution", "p": p, "proxy": emb_reg,
                    "why": f"через этот адрес открывается другой сайт ({emb_reg})"}
    if p >= GREY:
        return {"level": "caution", "p": p, "why": "адрес похож на подозрительный (серая зона)"}
    tq = lookalike(regdom)
    if tq:  # опечатка или похожие символы в имени известного домена (версия 1.4)
        brand, official, why = tq
        return {"level": "caution", "p": p, "brand": brand, "typosquat": official,
                "why": why + ". Не вводите здесь логин, пароль и данные карты"}
    bm = brand_mention(norm, regdom)
    if bm:
        brand, official, in_domain = bm
        if in_domain:  # имя бренда вшито в чужой домен — типичная подделка
            return {"level": "caution", "p": p, "brand": brand,
                    "why": f"домен похож на {brand}, но это не официальный сайт ({official}). "
                           f"Не вводите здесь логин, пароль и данные карты"}
        return {"level": "notice", "p": p, "brand": brand,
                "why": f"упоминается {brand}, но это не его официальный сайт ({official}). "
                       f"Не вводите здесь логин, пароль и данные карты"}
    return {"level": "safe", "p": p,
            "why": "признаков фишинга по адресу не найдено" + (" (хостинг-платформа)" if hosting else "")}
