"""Файлоподобный объект для чтения удалённого файла по HTTP Range (для pyarrow.parquet).

Позволяет читать из колоночного индекса Common Crawl только нужные колонки и группы строк,
не скачивая файлы целиком (каждый ~0,5 ГБ).
"""
import io
import time

import requests


class HttpRangeFile(io.RawIOBase):
    def __init__(self, url, size=None, retries=6):
        self.url, self.pos, self.retries = url, 0, retries
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "phishing-detector-coursework/1.0 (research)"
        self.size = size or int(self._req("HEAD").headers["content-length"])

    def _req(self, method, headers=None):
        for i in range(self.retries):
            try:
                r = self.s.request(method, self.url, headers=headers, timeout=120)
                if r.status_code in (200, 206):
                    return r
                if r.status_code in (403, 404):
                    r.raise_for_status()
            except requests.RequestException:
                if i == self.retries - 1:
                    raise
            time.sleep(2 * (i + 1))
        raise IOError(f"не удалось прочитать {self.url}")

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        if n == 0 or self.pos >= self.size:
            return b""
        end = min(self.pos + n, self.size) - 1
        data = self._req("GET", {"Range": f"bytes={self.pos}-{end}"}).content
        self.pos += len(data)
        return data

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)
