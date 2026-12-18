"""Единый расчёт метрик и графиков для всех моделей (для отчёта)."""
import json
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score, roc_auc_score,
                             roc_curve)

from common.paths import RESULTS


def evaluate(name, y_true, y_pred, y_proba=None, labels=None, extra=None):
    """Считает метрики, сохраняет results/<name>.json и матрицу ошибок PNG."""
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    n_classes = len(labels) if labels else len(np.unique(y_true))
    avg = "binary" if n_classes == 2 else "macro"
    res = {
        "model": name,
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, average=avg, zero_division=0),
        "recall": recall_score(y_true, y_pred, average=avg, zero_division=0),
        "f1": f1_score(y_true, y_pred, average=avg, zero_division=0),
        "averaging": avg,
        "n_test": int(len(y_true)),
    }
    if y_proba is not None:
        try:
            if n_classes == 2:
                p = y_proba[:, 1] if np.ndim(y_proba) == 2 else y_proba
                res["roc_auc"] = roc_auc_score(y_true, p)
                fpr, tpr, _ = roc_curve(y_true, p)
                plt.figure(figsize=(5, 5))
                plt.plot(fpr, tpr, label=f"AUC = {res['roc_auc']:.4f}")
                plt.plot([0, 1], [0, 1], "--", color="grey")
                plt.xlabel("Доля ложных срабатываний (FPR)")
                plt.ylabel("Доля обнаружений (TPR)")
                plt.title(f"ROC-кривая: {name}")
                plt.legend()
                plt.tight_layout()
                plt.savefig(RESULTS / f"{name}_roc.png", dpi=150)
                plt.close()
            else:
                res["roc_auc"] = roc_auc_score(y_true, y_proba, multi_class="ovr", average="macro")
        except ValueError:
            pass
    cm = confusion_matrix(y_true, y_pred)
    res["confusion_matrix"] = cm.tolist()
    res["report"] = classification_report(y_true, y_pred, target_names=labels, zero_division=0,
                                          output_dict=True)
    if extra:
        res.update(extra)

    plt.figure(figsize=(5, 4))
    plt.imshow(cm, cmap="Blues")
    ticks = labels or [str(i) for i in range(n_classes)]
    plt.xticks(range(n_classes), ticks, rotation=30)
    plt.yticks(range(n_classes), ticks)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            plt.text(j, i, str(cm[i, j]), ha="center", va="center",
                     color="white" if cm[i, j] > cm.max() / 2 else "black")
    plt.xlabel("Предсказанный класс")
    plt.ylabel("Истинный класс")
    plt.title(f"Матрица ошибок: {name}")
    plt.tight_layout()
    plt.savefig(RESULTS / f"{name}_cm.png", dpi=150)
    plt.close()

    with open(RESULTS / f"{name}.json", "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2, default=float)
    print(f"\n=== {name} ===")
    for k in ("accuracy", "precision", "recall", "f1", "roc_auc"):
        if k in res:
            print(f"{k:>10}: {res[k]:.4f}")
    print(classification_report(y_true, y_pred, target_names=labels, digits=4, zero_division=0))
    return res


def eval_unwanted_share(name, y_pred, classes, safe_class="ham"):
    """Проверка на наборе из одного класса (например, только русский спам):
    доли предсказанных классов и доля «нежелательных» (всё, кроме safe_class).
    Сохраняет results/<name>.json без ключа model, чтобы не попасть в сводную таблицу."""
    y_pred = np.asarray(y_pred)
    n = int(len(y_pred))
    shares = {c: float((y_pred == i).mean()) if n else 0.0 for i, c in enumerate(classes)}
    res = {"name": name, "n": n, "pred_share": shares,
           "unwanted_share": 1.0 - shares.get(safe_class, 0.0)}
    with open(RESULTS / f"{name}.json", "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=2)
    print(f"\n=== {name} === n={n}")
    for c, s in shares.items():
        print(f"{c:>10}: {s:.1%}")
    print(f"распознано как нежелательные (spam+phishing): {res['unwanted_share']:.1%}")
    return res


def plot_history(name, history):
    """history: dict списков, например {'train_loss': [...], 'val_loss': [...], 'val_f1': [...]}"""
    with open(RESULTS / f"{name}_history.json", "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)
    fig, ax = plt.subplots(1, 2, figsize=(10, 4))
    for k, v in history.items():
        (ax[0] if "loss" in k else ax[1]).plot(range(1, len(v) + 1), v, marker="o", label=k)
    ax[0].set_title("Функция потерь"); ax[0].set_xlabel("Эпоха"); ax[0].legend()
    ax[1].set_title("Качество на валидации"); ax[1].set_xlabel("Эпоха"); ax[1].legend()
    plt.suptitle(f"Процесс обучения: {name}")
    plt.tight_layout()
    plt.savefig(RESULTS / f"{name}_history.png", dpi=150)
    plt.close()


class Timer:
    def __enter__(self):
        self.t = time.perf_counter(); return self
    def __exit__(self, *a):
        self.seconds = time.perf_counter() - self.t
