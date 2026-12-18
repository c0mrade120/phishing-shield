"""Пункт 11 плана (версия 1.10): какие права просит приложение на странице «Разрешить доступ» (OAuth).

Мошенники всё чаще не крадут пароль, а просят «Войти через Google / Microsoft / VK / Яндекс» и выдать
их приложению доступ к почте или Диску (illicit consent grant). Пароль при этом вводится на настоящем
сайте, поэтому проверка адреса ничего не находит. Здесь адрес страницы согласия разбирается без сети:
  * поставщик (Google, Microsoft, VK, Яндекс, Mail.ru, GitHub, Facebook);
  * куда уйдёт доступ (redirect_uri — сайт приложения) и не похож ли он на фишинговый;
  * какие права просят — каждое переводится на понятный язык с оценкой опасности.
Параметры часто спрятаны во вложенном адресе (continue=, return_to=), поэтому разбор рекурсивный.
"""
import re
from urllib.parse import parse_qs, unquote, urlsplit

from common.url_features_v2 import registered_domain

H, M, L = "high", "medium", "low"

GOOGLE = {
    "https://mail.google.com/": (H, "читать, отправлять и навсегда удалять всю вашу почту Gmail"),
    "gmail.readonly": (H, "читать все ваши письма"),
    "gmail.modify": (H, "читать, менять и удалять ваши письма"),
    "gmail.send": (H, "отправлять письма от вашего имени"),
    "gmail.compose": (H, "писать и отправлять письма от вашего имени"),
    "gmail.insert": (M, "добавлять письма в ваш ящик"),
    "gmail.settings.basic": (H, "менять настройки почты, в том числе фильтры"),
    "gmail.settings.sharing": (H, "включать пересылку ваших писем на чужой адрес"),
    "gmail.metadata": (M, "видеть, с кем и когда вы переписываетесь"),
    "drive": (H, "видеть, менять и удалять все файлы на вашем Google Диске"),
    "drive.readonly": (H, "видеть и скачивать все файлы на вашем Google Диске"),
    "drive.file": (L, "работать только с файлами, которые вы сами откроете в этом приложении"),
    "drive.appdata": (L, "хранить свои настройки на вашем Диске"),
    "drive.metadata.readonly": (M, "видеть список всех файлов на Диске"),
    "documents": (H, "видеть и менять все ваши Google Документы"),
    "spreadsheets": (H, "видеть и менять все ваши Google Таблицы"),
    "contacts": (M, "видеть и менять ваши контакты"),
    "contacts.readonly": (M, "видеть ваши контакты"),
    "contacts.other.readonly": (M, "видеть адреса всех, с кем вы переписывались"),
    "calendar": (M, "видеть и менять ваш календарь"),
    "calendar.readonly": (M, "видеть ваш календарь"),
    "calendar.events": (M, "видеть и менять события календаря"),
    "photoslibrary": (M, "видеть и менять ваши Google Фото"),
    "photoslibrary.readonly": (M, "видеть ваши Google Фото"),
    "youtube": (H, "управлять вашим каналом YouTube"),
    "youtube.force-ssl": (H, "управлять вашим каналом YouTube, удалять видео и комментарии"),
    "youtube.readonly": (L, "видеть ваш канал YouTube"),
    "cloud-platform": (H, "полный доступ к вашим проектам Google Cloud"),
    "admin.directory.user": (H, "управлять учётными записями вашей организации"),
    "openid": (L, "узнать, что это вы"),
    "email": (L, "узнать ваш адрес почты"),
    "profile": (L, "видеть ваше имя и фото профиля"),
    "userinfo.email": (L, "узнать ваш адрес почты"),
    "userinfo.profile": (L, "видеть ваше имя и фото профиля"),
}
MICROSOFT = {
    "mail.read": (H, "читать всю вашу почту Outlook"),
    "mail.readwrite": (H, "читать, менять и удалять вашу почту"),
    "mail.send": (H, "отправлять письма от вашего имени"),
    "mailboxsettings.readwrite": (H, "менять настройки почты, в том числе правила пересылки"),
    "imap.accessasuser.all": (H, "полный доступ к почте по IMAP"),
    "ews.accessasuser.all": (H, "полный доступ к почтовому ящику"),
    "full_access_as_user": (H, "полный доступ к почтовому ящику"),
    "files.read.all": (H, "видеть все ваши файлы OneDrive и SharePoint"),
    "files.readwrite.all": (H, "видеть, менять и удалять все ваши файлы OneDrive"),
    "files.readwrite": (H, "видеть и менять ваши файлы OneDrive"),
    "sites.readwrite.all": (H, "менять все сайты SharePoint организации"),
    "directory.readwrite.all": (H, "менять каталог пользователей организации"),
    "directory.read.all": (M, "видеть каталог пользователей организации"),
    "contacts.read": (M, "видеть ваши контакты"),
    "contacts.readwrite": (M, "видеть и менять ваши контакты"),
    "calendars.readwrite": (M, "видеть и менять ваш календарь"),
    "calendars.read": (M, "видеть ваш календарь"),
    "chat.readwrite": (H, "читать и писать в ваших чатах Teams"),
    "offline_access": (M, "пользоваться доступом постоянно, пока вы сами его не отзовёте"),
    "user.read": (L, "видеть ваш профиль"),
    "user.readbasic.all": (M, "видеть имена и адреса всех сотрудников организации"),
    "openid": (L, "узнать, что это вы"), "profile": (L, "видеть ваше имя"), "email": (L, "узнать ваш адрес почты"),
}
VK_BITS = {2: ("friends", M, "видеть ваших друзей"), 4: ("photos", M, "видеть ваши фото"),
           8: ("audio", L, "доступ к аудиозаписям"), 16: ("video", L, "доступ к видеозаписям"),
           1024: ("status", L, "менять ваш статус"), 2048: ("notes", L, "доступ к заметкам"),
           4096: ("messages", H, "читать и отправлять ваши личные сообщения"),
           8192: ("wall", M, "публиковать записи на вашей стене"), 32768: ("ads", M, "управлять рекламным кабинетом"),
           65536: ("offline", M, "пользоваться доступом постоянно, даже когда вы не в сети"),
           131072: ("docs", M, "видеть ваши документы"), 262144: ("groups", M, "управлять вашими сообществами"),
           4194304: ("email", L, "узнать ваш адрес почты"), 134217728: ("market", M, "управлять товарами")}
VK = {n: (lv, t) for n, lv, t in VK_BITS.values()}
VK.update({"phone": (M, "узнать ваш номер телефона"), "vkid.personal_info": (L, "видеть имя и фото профиля")})
YANDEX = {
    "mail:imap_full": (H, "полный доступ к вашей Яндекс Почте по IMAP: читать и удалять письма"),
    "mail:imap_ro": (H, "читать все ваши письма в Яндекс Почте"),
    "mail:smtp": (H, "отправлять письма от вашего имени"),
    "cloud_api:disk.read": (H, "видеть и скачивать все файлы на вашем Яндекс Диске"),
    "cloud_api:disk.write": (H, "менять и удалять файлы на вашем Яндекс Диске"),
    "cloud_api:disk.info": (L, "видеть объём Диска"),
    "cloud_api:disk.app_folder": (L, "работать только со своей папкой на Диске"),
    "yadisk:disk": (H, "полный доступ к Яндекс Диску"),
    "direct:api": (M, "управлять рекламой в Директе"),
    "login:email": (L, "узнать ваш адрес почты"), "login:info": (L, "видеть ваше имя"),
    "login:avatar": (L, "видеть ваш аватар"), "login:birthday": (L, "узнать дату рождения"),
    "login:default_phone": (M, "узнать ваш номер телефона"),
}
MAILRU = {"userinfo": (L, "видеть имя и адрес почты"), "mail.imap": (H, "полный доступ к почте по IMAP")}
GITHUB = {"repo": (H, "читать и менять все ваши репозитории, включая закрытые"), "delete_repo": (H, "удалять ваши репозитории"),
          "workflow": (H, "менять сценарии GitHub Actions"), "admin:org": (H, "управлять вашей организацией"),
          "admin:repo_hook": (H, "менять веб-хуки репозиториев"), "write:packages": (M, "публиковать пакеты"),
          "gist": (M, "создавать gist"), "user": (M, "менять ваш профиль"), "read:user": (L, "видеть ваш профиль"),
          "user:email": (L, "узнать ваши адреса почты"), "read:org": (L, "видеть ваши организации")}
FACEBOOK = {"email": (L, "узнать ваш адрес почты"), "public_profile": (L, "видеть ваш профиль"),
            "user_friends": (M, "видеть ваших друзей"), "user_posts": (M, "видеть ваши записи"),
            "pages_manage_posts": (H, "публиковать от имени ваших страниц"), "pages_messaging": (H, "переписываться от имени страниц"),
            "ads_management": (H, "управлять рекламой и тратить деньги рекламного кабинета"),
            "business_management": (H, "управлять бизнес-аккаунтом")}

PROVIDERS = [  # (ключ, имя, правило адреса, словарь прав)
    ("google", "Google", re.compile(r"^accounts\.google\.com$"), GOOGLE),
    ("microsoft", "Microsoft", re.compile(r"^login\.(microsoftonline\.com|live\.com|microsoft\.com)$"), MICROSOFT),
    ("vk", "VK", re.compile(r"^(oauth|id)\.vk\.(com|ru)$"), VK),
    ("yandex", "Яндекс", re.compile(r"^oauth\.yandex\.(ru|com|by|kz)$"), YANDEX),
    ("mailru", "Mail.ru", re.compile(r"^(oauth|o2)\.mail\.ru$"), MAILRU),
    ("github", "GitHub", re.compile(r"^github\.com$"), GITHUB),
    ("facebook", "Facebook", re.compile(r"^(www\.|m\.)?facebook\.com$"), FACEBOOK),
]
NEST = ("continue", "return_to", "next", "redirect", "returnurl", "return_url", "followup", "flowname_url", "url")
LEVELS = {L: 0, M: 1, H: 2}


def _params(url: str, depth: int = 0) -> dict:
    """Параметры адреса вместе со вложенными адресами (continue=, return_to= ...)."""
    try:
        q = parse_qs(urlsplit(url).query, keep_blank_values=False)
    except ValueError:
        return {}
    out = {k.lower(): v[0] for k, v in q.items() if v}
    if depth < 3:
        for k in NEST:
            v = out.get(k)
            if v and re.match(r"^https?(:|%3a)", v, re.I):
                inner = _params(unquote(v) if "%3a" in v.lower()[:8] else v, depth + 1)
                for ik, iv in inner.items():
                    out.setdefault(ik, iv)
    return out


def _scope_items(provider: str, scope: str, table: dict) -> list:
    items = []
    if provider == "vk" and scope.isdigit():          # VK: число-маска прав
        n = int(scope)
        for bit, (name, lv, t) in VK_BITS.items():
            if n & bit:
                items.append((name, lv, t))
        return items
    for s in re.split(r"[\s,+]+", scope.strip()):
        if not s:
            continue
        key = s
        if provider == "google" and s.startswith("https://www.googleapis.com/auth/"):
            key = s.rsplit("/auth/", 1)[1]
        if provider == "microsoft":
            key = s.lower().rsplit("/", 1)[-1] if s.lower().startswith("https://") else s.lower()
        if key in table:
            items.append((s, *table[key]))
        else:
            # неизвестное право: по названию угадываем опасность
            lv = H if re.search(r"mail|drive|disk|files|write|admin|full|messages|repo", key, re.I) else M
            items.append((s, lv, f"право «{key}»"))
    return items


def analyze(url: str, url_verdict=None, whitelist=frozenset()) -> dict:
    """None, если это не страница выдачи доступа; иначе сводка с правами и уровнем."""
    try:
        sp = urlsplit(url)
        host = (sp.hostname or "").lower()
    except ValueError:
        return None
    prov = next((p for p in PROVIDERS if p[2].match(host)), None)
    if not prov:
        return None
    key, name, _, table = prov
    q = _params(url)
    path = sp.path.lower()
    is_auth = ("client_id" in q and ("redirect_uri" in q or "response_type" in q or "scope" in q)) and \
              re.search(r"oauth|authorize|/auth|consent|signin|dialog|login|identifier", path + " " + url.lower())
    if not is_auth:
        return None
    scope = q.get("scope", "")
    items = _scope_items(key, unquote(scope), table) if scope else []
    redir = q.get("redirect_uri", "")
    app_site, app_kind = "", "site"
    if redir:
        r = unquote(redir)
        if r.startswith(("urn:", "http://localhost", "http://127.0.0.1")) or re.match(r"^[a-z][a-z0-9.+-]*:/", r) and not r.startswith("http"):
            app_kind = "local"
        else:
            h = ""
            try:
                h = (urlsplit(r).hostname or "").lower()
                app_site = registered_domain(h, private=False) if h else ""
            except ValueError:
                pass
            # ключ доступа отдаётся в адресную строку самого поставщика (oauth.vk.com/blank.html):
            # так устроена известная схема «скопируйте адрес из браузера и пришлите нам»
            if prov[2].match(h if app_site else "") or r.split("#")[0].endswith("/blank.html"):
                app_kind, app_site = "token", ""
    worst = max((LEVELS[lv] for _, lv, _ in items), default=0)
    high = [t for _, lv, t in items if lv == H]
    med = [t for _, lv, t in items if lv == M]
    app_bad = False
    if app_site and url_verdict and app_site not in whitelist:
        try:
            app_bad = (url_verdict("https://" + app_site + "/") or {}).get("level") in ("caution", "danger")
        except Exception:  # noqa: BLE001
            app_bad = False
    who = (f"приложение с сайта {app_site}" if app_site else
           "программа на компьютере или телефоне" if app_kind == "local" else "стороннее приложение")
    level = "safe"
    lines = []
    if (app_bad and worst >= 1) or (app_kind == "token" and worst == 2):
        level = "caution"
    elif worst == 2 and app_site not in whitelist:
        level = "notice"
    if app_kind == "token" and worst >= 1:
        lines.append(f"После нажатия «Разрешить» ключ доступа к вашему {name} окажется прямо в адресной строке. "
                     "Никому не пересылайте этот адрес: просьба «скопируйте ссылку из браузера и пришлите» — "
                     "известная схема угона страницы, пароль при этом не нужен.")
    if items:
        if high:
            lines.append(f"{who.capitalize()} просит через {name}: " + "; ".join(high[:5]) + ".")
            lines.append("Такие права нужны почтовым программам и резервному копированию. Если вы не ставили такую "
                         "программу сами, нажмите «Отмена»: с этим доступом читают переписку и сбрасывают пароли "
                         "от других сайтов через вашу почту, а смена пароля доступ не отключает.")
        elif med:
            lines.append(f"{who.capitalize()} просит через {name}: " + "; ".join(med[:5]) + ".")
        else:
            lines.append(f"{who.capitalize()} просит через {name} только основное: " +
                         "; ".join(t for _, _, t in items[:3]) + ".")
    if app_bad:
        lines.append(f"Адрес приложения {app_site} похож на фишинговый.")
    return {"provider": name, "app": app_site, "app_kind": app_kind, "client_id": q.get("client_id", "")[:80],
            "scopes": [{"s": s[:80], "level": lv, "text": t} for s, lv, t in items[:20]],
            "worst": [L, M, H][worst], "level": level, "lines": lines, "app_bad": app_bad}
