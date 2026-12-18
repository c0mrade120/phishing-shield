"""URL-модели v2: кодирование символов, кэш признаков и архитектуры (PyTorch).

Кодирование символов то же, что в шаге 5 (легко повторить в JS):
  код = ord(c) - 30 для печатных ASCII (32..126), 1 для прочих, 0 = паддинг.
"""
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn

from common.paths import DATA_PROC
from common.url_features_v2 import FEATURE_NAMES_V2, url_features_v2

MAX_LEN = 200
VOCAB = 128
N_FEATS = len(FEATURE_NAMES_V2)
SPLITS = ["train", "val", "test", "fresh", "tranco_top", "tranco_tail", "legit_paths"]


def encode(urls, max_len=MAX_LEN):
    arr = np.zeros((len(urls), max_len), dtype=np.int64)
    for i, u in enumerate(urls):
        codes = [ord(c) - 30 if 32 <= ord(c) <= 126 else 1 for c in u[:max_len]]
        arr[i, :len(codes)] = codes
    return arr


def _feats_chunk(urls):
    return np.array([url_features_v2(u) for u in urls], dtype=np.float32)


def features(urls, workers=8):
    urls = list(urls)
    chunks = [urls[i:i + 20000] for i in range(0, len(urls), 20000)]
    if len(chunks) == 1:
        return _feats_chunk(urls)
    with Pool(workers) as p:
        return np.concatenate(p.map(_feats_chunk, chunks))


def load_split(name, with_feats=True, prefix="urls_v2"):
    """DataFrame сплита + матрица признаков v2 (кэшируется в data/processed/*.npy).
    prefix="urls_v3" — наборы модели v3 (шаг 11 с ключом --v3)."""
    df = pd.read_csv(DATA_PROC / f"{prefix}_{name}.csv", keep_default_na=False)
    df["url"] = df["url"].astype(str)
    if not with_feats:
        return df, None
    cache = DATA_PROC / f"{prefix}_{name}_feats.npy"
    if cache.exists():
        X = np.load(cache)
        if len(X) == len(df):
            return df, X
    X = features(df["url"].tolist())
    np.save(cache, X)
    return df, X


class Standardizer:
    """Нормировка признаков: log1p для неотрицательных счётчиков, затем (x - mean) / std.
    Параметры сохраняются в config для расширения."""

    def fit(self, X):
        Z = np.log1p(np.maximum(X, 0))
        self.mean = Z.mean(0); self.std = Z.std(0) + 1e-6
        return self

    def transform(self, X):
        return ((np.log1p(np.maximum(X, 0)) - self.mean) / self.std).astype(np.float32)

    def to_dict(self):
        return {"transform": "z = (log1p(max(x,0)) - mean) / std",
                "mean": self.mean.tolist(), "std": self.std.tolist()}


class CharCNNBiLSTM(nn.Module):
    """Символьная CNN + BiLSTM; при n_feats > 0 — гибрид с MLP по лексическим признакам."""

    def __init__(self, emb=64, conv=192, hidden=192, dropout=0.3, n_feats=0):
        super().__init__()
        self.emb = nn.Embedding(VOCAB, emb, padding_idx=0)
        self.convs = nn.ModuleList([nn.Conv1d(emb, conv, k, padding=k // 2) for k in (3, 5, 7)])
        self.lstm = nn.LSTM(conv * 3, hidden, batch_first=True, bidirectional=True)
        self.drop = nn.Dropout(dropout)
        self.n_feats = n_feats
        f_out = 0
        if n_feats:
            self.mlp = nn.Sequential(nn.Linear(n_feats, 128), nn.ReLU(), nn.Dropout(dropout),
                                     nn.Linear(128, 64), nn.ReLU())
            f_out = 64
        self.fc = nn.Sequential(nn.Linear(hidden * 4 + f_out, 128), nn.ReLU(),
                                nn.Dropout(dropout), nn.Linear(128, 2))

    def forward(self, x, feats=None):
        mask = (x != 0).unsqueeze(-1).float()
        e = self.emb(x).transpose(1, 2)
        c = torch.cat([torch.relu(conv(e)) for conv in self.convs], 1).transpose(1, 2)
        h, _ = self.lstm(self.drop(c))
        h_max = (h - (1 - mask) * 1e4).max(1).values
        h_mean = (h * mask).sum(1) / mask.sum(1).clamp(min=1)
        z = torch.cat([h_max, h_mean], 1)
        if self.n_feats:
            z = torch.cat([z, self.mlp(feats)], 1)
        return self.fc(z)


class CharTransformer(nn.Module):
    """Небольшой символьный трансформер (4 слоя, d=128); опционально + признаки."""

    def __init__(self, d=128, layers=4, heads=4, ff=384, dropout=0.1, n_feats=0):
        super().__init__()
        self.emb = nn.Embedding(VOCAB, d, padding_idx=0)
        self.pos = nn.Parameter(torch.zeros(1, MAX_LEN, d))
        nn.init.normal_(self.pos, std=0.02)
        layer = nn.TransformerEncoderLayer(d, heads, ff, dropout, batch_first=True,
                                           norm_first=True, activation="gelu")
        self.enc = nn.TransformerEncoder(layer, layers, enable_nested_tensor=False)
        self.norm = nn.LayerNorm(d)
        self.n_feats = n_feats
        f_out = 0
        if n_feats:
            self.mlp = nn.Sequential(nn.Linear(n_feats, 128), nn.ReLU(), nn.Dropout(dropout),
                                     nn.Linear(128, 64), nn.ReLU())
            f_out = 64
        self.fc = nn.Sequential(nn.Linear(d * 2 + f_out, 128), nn.ReLU(), nn.Dropout(dropout),
                                nn.Linear(128, 2))

    def forward(self, x, feats=None):
        pad = x == 0
        h = self.enc(self.emb(x) + self.pos[:, :x.shape[1]], src_key_padding_mask=pad)
        h = self.norm(h)
        mask = (~pad).unsqueeze(-1).float()
        h_max = (h - (1 - mask) * 1e4).max(1).values
        h_mean = (h * mask).sum(1) / mask.sum(1).clamp(min=1)
        z = torch.cat([h_max, h_mean], 1)
        if self.n_feats:
            z = torch.cat([z, self.mlp(feats)], 1)
        return self.fc(z)


ARCHS = {
    "cnn_big": lambda: CharCNNBiLSTM(n_feats=0),
    "hybrid": lambda: CharCNNBiLSTM(conv=128, hidden=128, n_feats=N_FEATS),
    "hybrid_big": lambda: CharCNNBiLSTM(n_feats=N_FEATS),
    "transformer": lambda: CharTransformer(n_feats=N_FEATS),
}
