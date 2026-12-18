"""Объяснение решения нейросети по странице (пункт 7 плана, версия 1.8).

Метод «закрытия признаков» (occlusion), как в common/explain.py для адресов: группа признаков по
очереди заменяется типичным значением чистых страниц (медиана легитимных страниц обучения,
models/page_ru_mlp_config.json -> legit_median), и нейросеть оценивает страницу снова. Чем сильнее
падает логит фишинга, тем больше группа повлияла на решение.
"""
import numpy as np

from common.page_model import FEATURES, transform, vectorize

GROUPS = {
    "поля карты, CVV и срока действия": ["has_card", "has_cvv", "has_expiry", "lx_card"],
    "поле или просьба ввести код из СМС": ["has_otp", "lx_code"],
    "поле пароля и слова о входе": ["n_password", "lx_login"],
    "просьба ввести паспорт, СНИЛС, дату рождения": ["has_docs_in", "lx_docs"],
    "слова о выплатах, компенсациях, возврате денег": ["lx_payout"],
    "срочность и угрозы блокировкой": ["lx_urgent"],
    "призы, подарки, бонусы": ["lx_prize"],
    "слова о посылках и доставке": ["lx_deliver"],
    "криптокошельки и сид-фразы": ["lx_crypto"],
    "отсылка в Telegram или WhatsApp": ["lx_tg"],
    "форма отправляет данные на чужой сайт, в .php или по почте": ["forms_ext", "forms_php", "forms_mailto", "forms_empty"],
    "ссылки ведут на чужой сайт или никуда": ["a_ext", "a_ext_ratio", "a_empty", "a_empty_ratio", "a_ext_domains"],
    "картинки и иконка загружены с чужого сайта": ["img_ext", "favicon_ext"],
    "нет реквизитов компании, политики конфиденциальности, контактов": ["lx_legal", "lx_company", "lx_contact"],
    "бедная страница: мало текста, меню, разделов": ["text_len", "n_words", "n_nav", "n_h", "lx_nav", "n_dom", "n_a"],
    "нет описания и служебных метатегов": ["has_desc", "has_og", "has_canonical", "n_meta", "has_viewport"],
    "чужой бренд в заголовке страницы": ["brand_foreign", "brand_own", "title_host_match"],
    "скрытые iframe": ["iframe_hidden", "n_iframe"],
    "имя сайта: много точек, цифр, дефисов": ["host_dots", "host_len", "host_digits", "host_hyphens"],
}
IDX = {f: i for i, f in enumerate(FEATURES)}


def _logit(model, X):
    z = model.sess.run(None, {"feats": ((X - model.mean) / model.std).astype(np.float32)})[0]
    return z[:, 1] - z[:, 0]


def explain(model, pf: dict, url: str, top: int = 3) -> list:
    """[(описание группы, вклад в логит)] — группы, сильнее всего поднявшие оценку фишинга."""
    med = model.cfg.get("legit_median")
    if not med:
        return []
    x = np.array(transform(vectorize(pf, url)), dtype=np.float32)
    rows = [x]
    names = []
    for name, feats in GROUPS.items():
        y = x.copy()
        for f in feats:
            y[IDX[f]] = med[IDX[f]]
        if not np.allclose(y, x):
            rows.append(y); names.append(name)
    z = _logit(model, np.stack(rows))
    drops = [(n, float(z[0] - zi)) for n, zi in zip(names, z[1:])]
    return [(n, round(d, 2)) for n, d in sorted(drops, key=lambda t: -t[1]) if d > 0.3][:top]
