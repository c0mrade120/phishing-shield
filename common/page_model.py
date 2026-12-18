"""Нейросеть по содержимому страницы (версия 1.7): признаки и применение модели.

Вход — «отпечаток» pgPageFeatures() из extension/pageinfo.js (числа и флаги, без текста страницы)
плюс признаки адреса и бренда, которые считает сервис. Одна и та же функция vectorize() используется
при обучении (scripts/44_train_page_ru.py) и в сервисе, поэтому признаки не расходятся.
"""
import json
import math
from pathlib import Path
from urllib.parse import urlsplit

from common.brand_guard import foreign_brands_in_text, load_brands
from common.url_features_v2 import registered_domain

JS_FEATURES = [
    "text_len", "n_words", "cyr_ratio",
    "lx_login", "lx_card", "lx_code", "lx_payout", "lx_urgent", "lx_prize", "lx_deliver", "lx_docs",
    "lx_crypto", "lx_pay", "lx_bank", "lx_legal", "lx_company", "lx_contact", "lx_nav", "lx_tg",
    "n_inputs", "n_inputs_vis", "n_password", "has_card", "has_cvv", "has_expiry", "has_otp", "has_tel",
    "has_email_in", "has_docs_in", "n_hidden_in",
    "n_forms", "forms_ext", "forms_empty", "forms_php", "forms_mailto", "forms_get", "n_buttons",
    "n_a", "a_ext", "a_empty", "a_ext_domains", "a_ext_ratio", "a_empty_ratio",
    "n_scripts", "scripts_ext", "scripts_inline", "n_img", "img_ext", "n_css", "n_iframe", "iframe_hidden",
    "n_meta", "has_desc", "has_og", "has_viewport", "has_canonical", "has_favicon", "favicon_ext",
    "n_nav", "n_h", "n_dom", "has_title", "title_host_match", "is_https", "path_depth",
]
SERVER_FEATURES = ["brand_foreign", "brand_own", "host_dots", "host_len", "host_digits", "host_hyphens"]
FEATURES = JS_FEATURES + SERVER_FEATURES


def _brand_own(text: str, regdom: str) -> int:
    low = (text or "").lower()
    for b in load_brands().values():
        if any(k.strip("=") in low for k in b["keywords"] if len(k.strip("=")) >= 4):
            for o in b["official"]:
                if regdom == o or regdom.endswith("." + o):
                    return 1
    return 0


def vectorize(pf: dict, url: str) -> list:
    f = (pf or {}).get("f") or {}
    host = (urlsplit(url).hostname or "").lower()
    regdom = registered_domain(host, private=False) if host else ""
    bt = (pf or {}).get("brand_text") or ""
    row = [float(f.get(k, 0) or 0) for k in JS_FEATURES]
    row += [float(len(foreign_brands_in_text(bt, regdom)) > 0), float(_brand_own(bt, regdom)),
            float(host.count(".")), float(len(host)), float(sum(c.isdigit() for c in host)),
            float(host.count("-"))]
    return row


def transform(row):
    """Сжатие длинных хвостов: log1p для счётчиков, доли и флаги как есть (title_host_match может быть -1)."""
    return [math.log1p(max(x, 0.0)) if x > 1 else x for x in row]


class PageModel:
    """MLP в ONNX + нормировка из config. p = вероятность фишинговой страницы."""

    def __init__(self, cfg_path: Path):
        import numpy as np
        import onnxruntime as ort
        self.cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
        self.np = np
        self.mean = np.array(self.cfg["mean"], dtype=np.float32)
        self.std = np.array(self.cfg["std"], dtype=np.float32)
        self.sess = ort.InferenceSession(str(Path(cfg_path).parent / self.cfg["model_file"]),
                                         providers=["CPUExecutionProvider"])
        self.thr = self.cfg["thresholds"]

    def predict(self, pf: dict, url: str) -> float:
        x = (self.np.array([transform(vectorize(pf, url))], dtype=self.np.float32) - self.mean) / self.std
        logits = self.sess.run(None, {"feats": x})[0][0]
        e = self.np.exp(logits - logits.max())
        return float(e[1] / e.sum())
