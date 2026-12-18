"""Учебный запуск по листингу Б.1 с проверкой разбиения по доменам."""
import argparse
import json

import numpy as np
import torch
from sklearn.metrics import f1_score, roc_auc_score
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from common.metrics import Timer, plot_history
from common.paths import MODELS
from common.url_features_v2 import FEATURE_NAMES_V2, host_of, registered_domain
from common.url_v2 import ARCHS, MAX_LEN, Standardizer, encode, load_split


def predict(model, loader, device):
    model.eval(); out = []
    with torch.no_grad(), torch.autocast(device.type, enabled=device.type == "cuda"):
        for xb, fb, *_ in loader:
            out.append(torch.softmax(model(xb.to(device), fb.to(device)).float(), 1)[:, 1].cpu().numpy())
    return np.concatenate(out)
 
 
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", choices=list(ARCHS), default="hybrid")
    ap.add_argument("--epochs", type=int, default=8)
    ap.add_argument("--batch", type=int, default=1024)
    ap.add_argument("--lr", type=float, default=2e-3)
    ap.add_argument("--patience", type=int, default=3)
    ap.add_argument("--limit", type=int, default=0, help="быстрая проверка: N строк train")
    ap.add_argument("--prefix", default="urls_v2", help="наборы данных: urls_v2 или urls_v3 (шаг 11 --v3)")
    ap.add_argument("--name", help="имя модели (по умолчанию url_v2_<arch>)")
    ap.add_argument("--init", help="дообучение: начальные веса из models/<init>.pt")
    a = ap.parse_args()
    if min(a.epochs, a.batch, a.patience) < 1 or a.limit < 0:
        ap.error("Invalid training parameters")
    name = a.name or f"url_v2_{a.arch}"
    torch.manual_seed(42)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
 
    tr, Ftr = load_split("train", prefix=a.prefix); va, Fva = load_split("val", prefix=a.prefix)
    if a.limit:
        tr, Ftr = tr.head(a.limit), Ftr[:a.limit]; va, Fva = va.head(max(2, a.limit // 4)), Fva[:max(2, a.limit // 4)]
    for frame in (tr, va):
        if set(frame["is_phishing"]) != {0, 1}:
            raise ValueError("Both splits need labels 0 and 1.")
        if "weight" in frame and not (np.isfinite(frame["weight"]) & (frame["weight"] > 0)).all():
            raise ValueError("Weights must be finite and positive.")
    groups = [{registered_domain(host_of(url)) for url in df["url"]} for df in (tr, va)]
    if groups[0] & groups[1]:
        raise ValueError("Train and validation must use disjoint domains.")
    std = Standardizer().fit(Ftr)
    wcol = lambda df: torch.tensor(df["weight"].values if "weight" in df else np.ones(len(df)), dtype=torch.float32)
    mk = lambda df, F: TensorDataset(torch.from_numpy(encode(df["url"].tolist())),
                                     torch.from_numpy(std.transform(F)),
                                     torch.tensor(df["is_phishing"].values, dtype=torch.long), wcol(df))
    dl_tr = DataLoader(mk(tr, Ftr), batch_size=a.batch, shuffle=True, drop_last=False)
    dl_va = DataLoader(mk(va, Fva), batch_size=a.batch * 2)
    yv = va["is_phishing"].values
 
    model = ARCHS[a.arch]()
    if a.init:
        model.load_state_dict(torch.load(MODELS / f"{a.init}.pt", map_location="cpu", weights_only=True))
        print("начальные веса:", a.init)
    model = model.to(device)
    n_params = sum(p.numel() for p in model.parameters())
    print(f"{name}: устройство {device}, параметров {n_params}, train {len(tr)}, val {len(va)}")
    lr = a.lr if a.arch != "transformer" else min(a.lr, 5e-4)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=lr, total_steps=a.epochs * len(dl_tr),
                                                pct_start=0.15)
    scaler = torch.amp.GradScaler(enabled=device.type == "cuda")
    loss_fn = nn.CrossEntropyLoss(reduction="none")
    hist = {"train_loss": [], "val_loss": [], "val_f1": [], "val_auc": []}
    best, patience, best_path = -1, 0, MODELS / f"{name}.pt"
 
    with Timer() as t:
        for ep in range(1, a.epochs + 1):
            model.train(); tot = 0
            for xb, fb, yb, wb in dl_tr:
                xb, fb, yb, wb = xb.to(device), fb.to(device), yb.to(device), wb.to(device)
                opt.zero_grad()
                with torch.autocast(device.type, enabled=device.type == "cuda"):
                    loss = (loss_fn(model(xb, fb), yb) * wb).sum() / wb.sum()
                scaler.scale(loss).backward()
                scaler.unscale_(opt); nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                scaler.step(opt); scaler.update(); sched.step()
                tot += loss.item() * len(xb)
            p = predict(model, dl_va, device)
            vloss = float(-np.mean(np.log(np.clip(np.where(yv == 1, p, 1 - p), 1e-7, 1))))
            f1 = f1_score(yv, p >= 0.5); auc = roc_auc_score(yv, p)
            hist["train_loss"].append(tot / (len(tr))); hist["val_loss"].append(vloss)
            hist["val_f1"].append(f1); hist["val_auc"].append(auc)
            print(f"эпоха {ep}: train_loss={hist['train_loss'][-1]:.4f} val_loss={vloss:.4f} "
                  f"val_f1={f1:.4f} val_auc={auc:.4f}", flush=True)
            if auc > best:
                best, patience = auc, 0
                torch.save(model.state_dict(), best_path)
            else:
                patience += 1
                if patience >= a.patience:
                    print("Ранняя остановка"); break
    plot_history(name, hist)
    print(f"Время обучения: {t.seconds:.0f} с, лучшая val_auc={best:.4f}")
 
    # экспорт в ONNX: два входа — коды символов и нормированные признаки
    model.load_state_dict(torch.load(best_path, map_location="cpu", weights_only=True))
    model.cpu().eval()
    dummy_x = torch.from_numpy(encode(["example.com/login"]))
    dummy_f = torch.zeros(1, len(FEATURE_NAMES_V2))
    onnx_path = MODELS / f"{name}.onnx"
    torch.onnx.export(model, (dummy_x, dummy_f), onnx_path, input_names=["input_ids", "feats"],
                      output_names=["logits"],
                      dynamic_axes={"input_ids": {0: "batch"}, "feats": {0: "batch"},
                                    "logits": {0: "batch"}},
                      opset_version=17, dynamo=False)
    cfg = {"model": name, "arch": a.arch, "max_len": MAX_LEN, "params": n_params,
           "encoding": "ord(c)-30 for 32<=ord(c)<=126 else 1; pad 0; input length fixed = max_len",
           "normalize": "lowercase, strip scheme, strip leading www., strip trailing /",
           # у cnn_big признаки не используются, и в ONNX остаётся только вход input_ids
           "inputs": ({"input_ids": f"int64 [batch, {MAX_LEN}]", "feats": f"float32 [batch, {len(FEATURE_NAMES_V2)}]"}
                      if model.n_feats else {"input_ids": f"int64 [batch, {MAX_LEN}]"}),
           "feature_names": FEATURE_NAMES_V2, "feature_norm": std.to_dict(),
           "classes": ["legit", "phishing"], "output": "logits -> softmax[:,1] = p_phishing",
           "train_seconds": t.seconds, "best_val_auc": best,
           "data_prefix": a.prefix, "init": a.init}
    (MODELS / f"{name}_config.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print("ONNX:", onnx_path, f"{onnx_path.stat().st_size / 1e6:.1f} МБ")
 
 
if __name__ == "__main__":
    main()
