"""Защита сервиса (версия 1.14).

1) Запросы к самому сервису: принимаются только с Host 127.0.0.1:<порт> или localhost:<порт>
   (защита от DNS rebinding: страница evil.com, чьё имя вдруг указывает на 127.0.0.1, присылает Host: evil.com).
   Запросы, пришедшие из браузера (у них всегда есть Origin или Sec-Fetch-*), — только от расширения
   (chrome-extension:// у Chrome/Edge, extension://, moz-extension://). Локальные программы без Origin
   (тесты, скрипты проекта) по-прежнему работают: им нужен заголовок X-Phish-Guard.
2) Запросы сервиса в интернет (раскрытие коротких ссылок, анализатор ссылок): адреса локальной сети,
   127.x, 10.x, 172.16–31.x, 192.168.x, 169.254.x, ::1, fc00::/7, fe80::/10 не запрашиваются —
   иначе через «проверку ссылки» можно было бы опрашивать роутер и сервисы на этом компьютере (SSRF).
   Имя хоста разрешается в адреса заранее, и проверяются ВСЕ адреса.
"""
import ipaddress
import socket
from urllib.parse import urlsplit

EXT_ORIGINS = ("chrome-extension://", "extension://", "moz-extension://")
LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost")
LOCAL_SUFFIX = (".localhost", ".local", ".lan", ".home", ".internal", ".intranet", ".corp", ".home.arpa")


def host_ok(host_header: str, port: int) -> bool:
    h = (host_header or "").strip().lower()
    return h in (f"127.0.0.1:{port}", f"localhost:{port}")


def origin_ok(headers) -> bool:
    """headers: объект с .get(). Без Origin и без Sec-Fetch-* — локальная программа, а не браузер."""
    origin = (headers.get("Origin") or "").strip().lower()
    if origin:
        return origin.startswith(EXT_ORIGINS)
    site = (headers.get("Sec-Fetch-Site") or "").strip().lower()
    # браузер прислал запрос без Origin (GET с другого сайта): пускаем только «свои» (none / same-origin)
    return site in ("", "none", "same-origin")


def _ip_bad(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return True
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
            or a.is_unspecified or (isinstance(a, ipaddress.IPv4Address) and a in ipaddress.ip_network("100.64.0.0/10")))


def public_url(url: str, resolve: bool = True) -> tuple:
    """(можно ли запрашивать, причина). Только http/https на публичные адреса."""
    try:
        s = urlsplit(url)
        host = (s.hostname or "").lower().rstrip(".")
        port = s.port
    except ValueError:
        return False, "неверный адрес"
    if s.scheme not in ("http", "https") or not host:
        return False, "не http/https"
    if host in LOCAL_NAMES or host.endswith(LOCAL_SUFFIX) or "." not in host and ":" not in host:
        return False, "адрес локальной сети"
    try:                                   # хост-IP: 127.1, 0x7f000001, 2130706433 — тоже ловим
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal or host.replace(".", "").isdigit() or host.startswith("0x"):
        try:
            ip = socket.gethostbyname(host) if not literal else host
        except OSError:
            return False, "неверный адрес"
        return (False, "адрес локальной сети") if _ip_bad(ip) else (True, "")
    if not resolve:
        return True, ""
    try:
        infos = socket.getaddrinfo(host, port or (443 if s.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except OSError:
        return False, "имя не найдено"
    if not infos or any(_ip_bad(i[4][0]) for i in infos):
        return False, "адрес локальной сети"
    return True, ""
