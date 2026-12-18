"""Собирает иконки Lucide (assets/icons/*.svg, лицензия ISC) в один файл assets/icons.js.

Иконки встраиваются в разметку строкой, поэтому их цвет берётся из CSS (stroke="currentColor"),
и они работают и на страницах расширения, и внутри плашек на сайтах (Shadow DOM).
Запуск: python extension/assets/build_icons.py
"""
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
icons = {}
for p in sorted((HERE / "icons").glob("*.svg")):
    s = p.read_text(encoding="utf-8")
    s = re.sub(r"<!--.*?-->", "", s, flags=re.S)
    inner = re.search(r"<svg[^>]*>(.*)</svg>", s, flags=re.S).group(1)
    icons[p.stem] = re.sub(r"\s+", " ", inner).replace("> <", "><").strip()

js = (
    "// Иконки Lucide (https://lucide.dev, лицензия ISC, см. assets/icons/LICENSE-lucide.txt).\n"
    "// Файл собран скриптом assets/build_icons.py, руками не править.\n"
    f"const PG_ICON_PATHS = {json.dumps(icons, ensure_ascii=False, indent=0)};\n"
    "function pgIcon(name, size = 18, stroke = 2) {\n"
    "  const d = PG_ICON_PATHS[name] || \"\";\n"
    "  return `<svg class=\"ic ic-${name}\" xmlns=\"http://www.w3.org/2000/svg\" width=\"${size}\" height=\"${size}\" "
    "viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"${stroke}\" stroke-linecap=\"round\" "
    "stroke-linejoin=\"round\" aria-hidden=\"true\">${d}</svg>`;\n"
    "}\n"
    "// <i data-icon=\"name\"></i> на страницах расширения заменяется на иконку\n"
    "function pgIconsIn(root = document) {\n"
    "  root.querySelectorAll(\"[data-icon]\").forEach((el) => {\n"
    "    el.innerHTML = pgIcon(el.dataset.icon, +(el.dataset.size || 18), +(el.dataset.stroke || 2));\n"
    "  });\n"
    "}\n"
)
(HERE / "icons.js").write_text(js, encoding="utf-8")
print(len(icons), "иконок ->", HERE / "icons.js")
