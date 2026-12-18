"""Загрузка URL-наборов для обучения (общая для шагов 4 и 5)."""
import pandas as pd

from common.paths import DATA_PROC

TRAIN_SETS = ("phiusiil", "combined")


def load_url_splits(train_set: str = "phiusiil", seed: int = 42):
    """Возвращает (train, val, test_phiusiil, test_ext или None).

    phiusiil — обучение только на PhiUSIIL;
    combined — PhiUSIIL train + внешний train (val аналогично), перемешанные.
    Тесты всегда отдельные: тест PhiUSIIL и внешний тест (urls_ext_test.csv).
    """
    tr, va, te = (pd.read_csv(DATA_PROC / f"urls_{s}.csv") for s in ("train", "val", "test"))
    ext_test_path = DATA_PROC / "urls_ext_test.csv"
    te_ext = pd.read_csv(ext_test_path) if ext_test_path.exists() else None
    if train_set == "combined":
        assert te_ext is not None, "Сначала запусти scripts/02_prepare_urls.py с внешним набором"
        ext_tr, ext_va = (pd.read_csv(DATA_PROC / f"urls_ext_{s}.csv") for s in ("train", "val"))
        tr = pd.concat([tr, ext_tr]).sample(frac=1, random_state=seed).reset_index(drop=True)
        va = pd.concat([va, ext_va]).sample(frac=1, random_state=seed).reset_index(drop=True)
    for d in (tr, va, te, te_ext):
        if d is not None:
            d["url"] = d["url"].fillna("").astype(str)
    return tr, va, te, te_ext


def model_name(base: str, train_set: str) -> str:
    return base + ("_combined" if train_set == "combined" else "")
