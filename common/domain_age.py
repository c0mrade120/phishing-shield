"""Возраст домена: дата регистрации из RDAP (rdap.org) или WHOIS (порт 43).

Фишинговые сайты обычно живут на доменах, которым несколько дней. Запрос уходит только
для адресов из серой зоны (уровни «внимание» и «осторожно») или со страницы с подозрительной
формой, а в интернет передаётся лишь имя домена (без пути и параметров).
Ответы кешируются в data/feeds/domain_age_cache.json: повторный запрос не нужен.
"""
import json
import re
import socket
import threading
import time
import urllib.request
from datetime import datetime, timezone

from common.paths import ROOT

CACHE_FILE = ROOT / "data" / "feeds" / "domain_age_cache.json"
UA = {"User-Agent": "phishing-shield/1.1 (local coursework tool)"}
YOUNG_DAYS = 30                     # домен моложе месяца считаем «молодым»
CACHE_TTL_DAYS = 7                  # дата регистрации не меняется, но неудачи перепроверяем
CREATED_RE = re.compile(
    r"(?im)^[ \t]*(?:created|creation date|created on|registered on|registration date|"
    r"domain registration date|registration time|registered)[ \t]*:[ \t]*(.+?)\s*$")

_lock = threading.Lock()
_cache = None
_whois_servers = {}


def _load():
    global _cache
    if _cache is None:
        try:
            _cache = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            _cache = {}
    return _cache


def _save():
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = CACHE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(_cache, ensure_ascii=False), encoding="utf-8")
    tmp.replace(CACHE_FILE)


def _parse_date(s: str):
    s = s.strip()
    m = re.search(r"(\d{4})[-./](\d{2})[-./](\d{2})", s)            # 2026-11-01, 2026.11.01
    if m:
        y, mo, d = map(int, m.groups())
    else:
        m = re.search(r"(\d{2})[-./](\d{2})[-./](\d{4})", s)        # 01.11.2026
        if m:
            d, mo, y = map(int, m.groups())
        else:
            m = re.search(r"(\d{1,2})-([A-Za-z]{3})-(\d{4})", s)    # 01-Nov-2026
            if not m:
                return None
            try:
                return datetime.strptime(m.group(0), "%d-%b-%Y").replace(tzinfo=timezone.utc)
            except ValueError:
                return None
    try:
        return datetime(y, mo, d, tzinfo=timezone.utc)
    except ValueError:
        return None


def _rdap(domain: str, timeout: float):
    req = urllib.request.Request("https://rdap.org/domain/" + domain, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        j = json.loads(r.read())
    for e in j.get("events", []):
        if e.get("eventAction") == "registration":
            return _parse_date(e["eventDate"])
    return None


def _whois_query(server: str, q: str, timeout: float) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((q + "\r\n").encode("idna" if not q.isascii() else "ascii"))
        out = b""
        while len(out) < 200_000:
            d = s.recv(4096)
            if not d:
                break
            out += d
    return out.decode("utf-8", "replace")


def _whois(domain: str, timeout: float):
    tld = domain.rsplit(".", 1)[-1]
    if tld not in _whois_servers:
        iana = _whois_query("whois.iana.org", tld, timeout)
        m = re.search(r"(?m)^whois:[ \t]*(\S+)", iana)
        _whois_servers[tld] = m.group(1) if m else None
    srv = _whois_servers[tld]
    if not srv:
        return None
    for m in CREATED_RE.finditer(_whois_query(srv, domain, timeout)):
        d = _parse_date(m.group(1))
        if d:
            return d
    return None


def lookup(domain: str, timeout: float = 6.0) -> dict:
    """{'days': int|None, 'created': 'YYYY-MM-DD'|None, 'source': 'rdap'|'whois'|None}."""
    domain = domain.lower().strip(".")
    now = time.time()
    with _lock:
        hit = _load().get(domain)
    if hit and (hit.get("created") or now - hit.get("checked", 0) < 86400):
        if hit.get("created"):
            created = datetime.fromisoformat(hit["created"]).replace(tzinfo=timezone.utc)
            return {**hit, "days": (datetime.now(timezone.utc) - created).days, "cached": True}
        return {**hit, "days": None, "cached": True}
    created, source, error = None, None, None
    for name, fn in (("rdap", _rdap), ("whois", _whois)):
        try:
            created = fn(domain, timeout)
            if created:
                source = name
                break
        except Exception as e:  # сеть, 404 у RDAP для зон .ru/.рф — пробуем WHOIS
            error = f"{name}: {type(e).__name__}"
    rec = {"created": created.date().isoformat() if created else None, "source": source,
           "checked": now, "error": None if created else error}
    with _lock:
        _load()[domain] = rec
        _save()
    days = (datetime.now(timezone.utc) - created).days if created else None
    return {**rec, "days": days, "cached": False}


if __name__ == "__main__":
    import sys
    for d in sys.argv[1:] or ["sberbank.ru", "example.com"]:
        print(d, lookup(d))
