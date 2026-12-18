"""Пункт 17 плана (версия 1.12): своя нейросеть «реклама или нет» по адресу запроса (scripts/55–56).

Учитель — списки EasyList + RuAdList: по ним размечены 162 тыс. адресов ресурсов с 5,2 тыс. сайтов;
сама блокировка решается нейросетью, без списков. Порог свой для каждого типа запроса
(не больше 0,2% ложных на проверочной выборке).
"""
import json
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import onnxruntime as ort


class AdModel:
    def __init__(self, cfg_path: Path):
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        self.cfg = cfg
        self.sess = ort.InferenceSession(str(cfg_path.parent / cfg["model_file"]), providers=["CPUExecutionProvider"])
        self.maxlen = cfg["maxlen"]
        self.cidx = {c: i + 2 for i, c in enumerate(cfg["chars"])}
        self.types = cfg["types"]
        self.thr = cfg.get("threshold_by_type") or {t: cfg["threshold"] for t in self.types}

    def _enc(self, u):
        try:
            s = urlsplit(u)
            t = ((s.hostname or "") + (s.path or "/") + ("?" + s.query if s.query else "")).lower()[:self.maxlen]
        except ValueError:
            t = u.lower()[:self.maxlen]
        a = np.zeros(self.maxlen, dtype=np.int64)
        for i, c in enumerate(t):
            a[i] = self.cidx.get(c, 1)
        return a

    def predict(self, items: list, page_rd: str = "", regdom=None) -> list:
        """items: [{"u": адрес, "t": тип}] -> [{"u", "t", "p", "ad"}]."""
        items = [x for x in items if str(x.get("u", "")).startswith(("http://", "https://"))][:300]
        if not items:
            return []
        X = np.stack([self._enc(str(x["u"])[:2000]) for x in items])
        T = np.array([self.types.index(x.get("t")) if x.get("t") in self.types else 0 for x in items], dtype=np.int64)
        F = np.array([float(bool(regdom and page_rd and regdom(str(x["u"])) != page_rd)) for x in items], dtype=np.float32)
        p = 1 / (1 + np.exp(-self.sess.run(None, {"x": X, "t": T, "f": F})[0]))
        out = []
        for x, pi, ti in zip(items, p, T):
            tname = self.types[int(ti)]
            out.append({"u": x["u"], "t": tname, "p": round(float(pi), 4), "ad": bool(pi >= self.thr.get(tname, 0.9))})
        return out
