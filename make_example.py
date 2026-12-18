"""Create small offline CSV fixtures in the format expected by train_url.py."""
import csv
from pathlib import Path


def main():
    base = Path(__file__).resolve().parent / "data" / "processed"
    base.mkdir(parents=True, exist_ok=True)
    for split, domain in (("train", "example.org"), ("val", "example.com")):
        path = base / f"demo_{split}.csv"
        if path.exists():
            print(f"Keeping existing {path.name}")
            continue
        with path.open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["url", "is_phishing"])
            for index in range(16):
                writer.writerow([f"site{index}.{domain}/test", index % 2])
        print(f"Created {path.name}")


if __name__ == "__main__":
    main()
