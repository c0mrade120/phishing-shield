from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_RAW = ROOT / "data" / "raw"
DATA_PROC = ROOT / "data" / "processed"
MODELS = ROOT / "models"
RESULTS = ROOT / "results"

for p in (DATA_RAW, DATA_PROC, MODELS, RESULTS):
    p.mkdir(parents=True, exist_ok=True)
