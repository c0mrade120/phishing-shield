"""Проверка содержимого страницы: простые правила без обучения.

Контент-скрипт расширения присылает признаки страницы (поле пароля или карты, куда отправляется
форма, заголовок, логотип, иконка, скрытые iframe, доля внешних ссылок). Модель по HTML
давала на живых сайтах 11–36 % ложных тревог, поэтому здесь только правила, и все они
срабатывают лишь на странице, где просят пароль или данные карты:

  сильные признаки
    F1  форма с паролем/картой отправляется на чужой домен (или на mailto:)
    F2  чужой бренд в заголовке, названии сайта или адресе иконки, а домен не его
  слабые признаки (только поясняют, уровень не меняют)
    W1  скрытые iframe с чужого непопулярного сайта
    W2  почти все ссылки ведут на другой сайт (наборы фишинга копируют меню оригинала)
    W3  иконка сайта загружена с чужого домена
    W4  единственный чужой бренд в логотипах

Итог: 1 сильный -> «осторожно» (плашка, без блокировки); 2 сильных или сильный + молодой
домен -> «ОПАСНО». Проверка на живых сайтах (scripts/21_page_rules_eval.py) показала, что
значки платёжных систем в подвале и вход через соседний домен той же компании встречаются
на честных сайтах, поэтому одного признака для блокировки недостаточно.
"""
from urllib.parse import urlsplit

from common.brand_guard import foreign_brands_in_text
from common.url_features_v2 import registered_domain


def _regdom_of_abs(url: str) -> str:
    try:
        h = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
    return registered_domain(h, private=False) if h else ""


# Версия 1.3: поведение скриптов (extension/inject.js) и поддельные элементы (extension/pageinfo.js).
# Эти признаки не требуют поля пароля. Код -> (сильный?, пояснение).
BEHAVIOR = {
    "clickfix":          (True,  "страница скопировала команду в буфер обмена и просит выполнить её через Win+R"),
    "clip_read_silent":  (True,  "скрипт пытается прочитать буфер обмена без вашего действия"),
    "keyboard_lock":     (True,  "скрипт пытается перехватить клавиатуру или мышь, чтобы не дать уйти со страницы"),
    "dialog_loop":       (True,  "страница засыпает всплывающими окнами"),
    "history_trap":      (True,  "страница не даёт вернуться назад (подменяет историю переходов)"),
    "bitb":              (True,  "на странице нарисовано поддельное окно браузера с адресом входа"),
    "scareware":         (True,  "страница пугает заражением компьютера и просит позвонить или установить программу"),
    "invisible_overlay": (True,  "невидимый слой поверх страницы перехватывает нажатия"),
    # версия 1.10, пункт 13
    "notif_bait":        (True,  "страница выманивает разрешение на уведомления («нажмите Разрешить, если вы не робот»). "
                                 "После этого она будет присылать рекламу и фишинговые ссылки, даже когда вкладка закрыта"),
    "tab_disguise":      (True,  "пока вы были на другой вкладке, страница сменила заголовок и значок и теперь выглядит как "
                                 "страница входа: так подменяют вкладки (tabnabbing), чтобы вы ввели пароль заново"),
    "push_silent":       (False, "страница подписывает браузер на push-уведомления без вашего действия"),
    # версия 1.11, пункты 15–16. «notice» — сам по себе даёт уровень «внимание» (не фишинг, но обман)
    "clickjack_iframe":  (True,  "поверх страницы лежит невидимая рамка с другого сайта: нажимая на кнопку, вы на самом деле "
                                 "нажимаете в чужой рамке (кликджекинг) — так ставят лайки, подписки и разрешения за вас"),
    "popup_storm":       ("notice", "страница открывает новые окна и вкладки одно за другим"),
    "popunder":          ("notice", "страница открывает рекламное окно позади текущего (pop-under), чтобы вы его не заметили"),
    "hidden_player":     ("notice", "на странице спрятан проигрыватель, который сам воспроизводит видео или звук: так накручивают "
                                    "просмотры рекламы за ваш счёт (трафик, нагрузка на компьютер)"),
    "hidden_frames_many": ("notice", "страница незаметно загружает несколько скрытых видеопроигрывателей с других сайтов "
                                     "(накрутка просмотров и показов рекламы)"),
    "clip_write_silent": (False, "скрипт меняет буфер обмена без вашего действия"),
    "clip_hijack_copy":  (False, "скрипт подменяет то, что вы копируете"),
    "notif_onload":      (False, "страница сразу просит разрешить уведомления: не нажимайте «Разрешить», через "
                                 "уведомления сайты присылают рекламу и фишинговые ссылки"),
    "beforeunload_trap": (False, "страница мешает закрыть вкладку"),
    "popup_on_click":    (False, "любое нажатие открывает новое окно"),
    "fake_close":        (False, "крестик «закрыть» на самом деле ссылка на другой сайт"),
    "dead_close":        (False, "крестик «закрыть» ни на что не нажимается"),
}


def analyze_behavior(page: dict) -> dict:
    """Сигналы поведения и поддельных элементов: {'strong': [...], 'weak': [...], 'codes': [...]}."""
    codes = []
    for c in list(page.get("behaviors") or [])[:20] + list(page.get("fakes") or [])[:20]:
        c = str(c)
        if c in BEHAVIOR and c not in codes:
            codes.append(c)
    return {"strong": [BEHAVIOR[c][1] for c in codes if BEHAVIOR[c][0] is True],
            "weak": [BEHAVIOR[c][1] for c in codes if BEHAVIOR[c][0] is False],
            "notice": [BEHAVIOR[c][1] for c in codes if BEHAVIOR[c][0] == "notice"], "codes": codes}


def analyze(page: dict, regdom: str, whitelist=frozenset()) -> dict:
    """Возвращает {'strong': [...], 'weak': [...], 'brand': str|None}."""
    strong, weak, brand = [], [], None
    has_cred = bool(page.get("has_password") or page.get("has_card"))
    if not has_cred or not regdom:
        return {"strong": strong, "weak": weak, "brand": None, "has_cred": has_cred}

    # F1: куда уходит форма
    for a in (page.get("form_actions") or [])[:5]:
        a = str(a)[:500]
        if a.lower().startswith("mailto:"):
            strong.append("форма отправляет введённые данные по почте (mailto)")
            break
        if not a.lower().startswith(("http://", "https://")):
            continue
        rd = _regdom_of_abs(a)
        if rd and rd != regdom and rd not in whitelist:
            strong.append(f"форма с паролем или картой отправляет данные на чужой сайт {rd}")
            break

    # F2: чужой бренд в заголовке, логотипе, названии сайта или адресе иконки
    # Логотипы — только слабый признак: в подвале магазинов стоят значки PayPal, Visa, «Войти через VK».
    favicon = str(page.get("favicon") or "")[:300]
    text = " ".join(str(page.get(k) or "")[:300] for k in ("title", "site_name"))
    fav_rd = _regdom_of_abs(favicon) if favicon.startswith("http") else ""
    brands = foreign_brands_in_text(text + " " + (favicon if fav_rd != regdom else ""), regdom)
    if brands:
        brand, official = brands[0]
        strong.append(f"страница оформлена как {brand}, но это не официальный сайт ({official})")
    else:
        logos = foreign_brands_in_text(str(page.get("logo_text") or "")[:300], regdom, limit=5)
        if len(logos) == 1:              # ровно один чужой бренд в логотипах; ряд платёжных значков не в счёт
            brand = logos[0][0]
            weak.append(f"на странице логотип {brand}")

    # слабые признаки
    # скрытые iframe считаем только с чужих и непопулярных сайтов (счётчики Google и Яндекса не в счёт)
    hidden = [rd for rd in (_regdom_of_abs(str(s)) for s in (page.get("hidden_iframes") or [])[:10]
                            if str(s).startswith("http"))
              if rd and rd != regdom and rd not in whitelist]
    if hidden:
        weak.append(f"на странице скрытый iframe с {hidden[0]}")
    n_links = int(page.get("n_links") or 0)
    if n_links >= 10 and float(page.get("ext_links_ratio") or 0) >= 0.8:
        weak.append("почти все ссылки ведут на другой сайт")
    if fav_rd and fav_rd != regdom and fav_rd not in whitelist:
        weak.append(f"иконка сайта загружена с {fav_rd}")
    return {"strong": strong, "weak": weak, "brand": brand, "has_cred": has_cred}
