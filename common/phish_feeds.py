"""Списки известного фишинга: OpenPhish (публичная лента) и PhishTank (проверенные и живые).

Списки скачиваются только по кнопке «Обновить списки» в окне расширения (или командой
python -m common.phish_feeds) и хранятся в data/feeds/. Сервис при запуске читает последние
скачанные файлы. Совпадение со списком — уровень «ОПАСНО» без участия модели.

Сравнение:
  * точный адрес (после normalize_url, без хвостового «/») — всегда;
  * весь хост — только если он не из белого списка популярных сайтов и не хостинг-платформа
    (иначе одна фишинговая страница на sites.google.com заблокировала бы весь сервис).
"""
import csv
import gzip
import io
import json
import threading
import time
import urllib.request

from common.paths import ROOT
from common.url_features_v2 import host_of, registered_domain
from common.url_utils import normalize_url

FEEDS_DIR = ROOT / "data" / "feeds"
UA = {"User-Agent": "phishing-shield/1.1 (local coursework tool)"}
SOURCES = {
    "openphish": "https://openphish.com/feed.txt",
    "phishtank": "https://data.phishtank.com/data/online-valid.csv.gz",
}


def _norm(url: str) -> str:
    return normalize_url(url).split("#")[0].rstrip("/")


class PhishFeeds:
    def __init__(self, whitelist=frozenset(), hosting=frozenset()):
        self.wl, self.hosting = whitelist, hosting
        self.lock = threading.Lock()
        self.urls, self.hosts = {}, {}         # адрес/хост -> источник
        self.meta = {}                          # источник -> {count, updated, error}
        self.updating = False
        self.load()

    # ---------------------------------------------------------------- чтение
    def _read_source(self, name):
        path = FEEDS_DIR / f"{name}.txt"
        if not path.exists():
            return []
        return [l.strip() for l in path.read_text(encoding="utf-8", errors="replace").splitlines()
                if l.strip().lower().startswith(("http://", "https://"))]

    def load(self):
        urls, hosts = {}, {}
        try:
            meta = json.loads((FEEDS_DIR / "feeds_meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            meta = {}
        for name in SOURCES:
            lst = self._read_source(name)
            for u in lst:
                n = _norm(u)
                urls.setdefault(n, name)
                h = host_of(n)
                rd = registered_domain(h, private=False)
                if h and rd not in self.wl and rd not in self.hosting and h not in self.hosting:
                    hosts.setdefault(h, name)
            meta.setdefault(name, {})["count"] = len(lst)
        with self.lock:
            self.urls, self.hosts, self.meta = urls, hosts, meta

    # ---------------------------------------------------------------- проверка
    def match(self, url: str):
        n = _norm(url)
        with self.lock:
            src = self.urls.get(n)
            if src:
                return {"source": src, "how": "адрес"}
            h = host_of(n)
            src = self.hosts.get(h)
            if src:
                return {"source": src, "how": "сайт"}
        return None

    def status(self):
        with self.lock:
            return {"sources": self.meta, "urls": len(self.urls), "hosts": len(self.hosts),
                    "updating": self.updating}

    # ---------------------------------------------------------------- обновление
    @staticmethod
    def _download(name):
        req = urllib.request.Request(SOURCES[name], headers=UA)
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
        if name == "openphish":
            return [l.strip() for l in raw.decode("utf-8", "replace").splitlines() if l.strip()]
        text = gzip.decompress(raw).decode("utf-8", "replace") if raw[:2] == b"\x1f\x8b" else raw.decode()
        return [row["url"] for row in csv.DictReader(io.StringIO(text)) if row.get("url")]

    def update(self):
        """Скачивает обе ленты. Неудача одной не мешает другой; старый файл остаётся."""
        with self.lock:
            if self.updating:
                return self.status()
            self.updating = True
        try:
            FEEDS_DIR.mkdir(parents=True, exist_ok=True)
            meta_path = FEEDS_DIR / "feeds_meta.json"
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                meta = {}
            for name in SOURCES:
                m = meta.setdefault(name, {})
                try:
                    lst = self._download(name)
                    if len(lst) < 10:
                        raise ValueError(f"в списке всего {len(lst)} адресов")
                    tmp = FEEDS_DIR / f"{name}.tmp"
                    tmp.write_text("\n".join(lst), encoding="utf-8")
                    tmp.replace(FEEDS_DIR / f"{name}.txt")
                    m.update(updated=time.strftime("%Y-%m-%d %H:%M"), count=len(lst), error=None)
                except Exception as e:
                    m["error"] = f"{type(e).__name__}: {str(e)[:120]}"
            meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
        finally:
            with self.lock:
                self.updating = False
        self.load()
        return self.status()


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(PhishFeeds().update(), ensure_ascii=False, indent=1))
