# Оформление расширения (версия 1.5)

Одна тёмная тема и один шрифт. Всё лежит внутри расширения, с внешних адресов ничего не загружается.

| Что | Откуда | Лицензия |
|---|---|---|
| Шрифт Onest, `fonts/onest-*.woff2` | github.com/simpals/onest, пакет @fontsource/onest 5.3.1 | SIL Open Font License 1.1, `fonts/LICENSE-onest-OFL.txt` |
| Иконки Lucide, `icons/*.svg` | lucide.dev, пакет lucide-static 1.72.0 | ISC, `icons/LICENSE-lucide.txt` |

* `ui.css` — общие цвета, шрифт, кнопки и переключатели для окна, страницы блокировки и журнала.
* `icons.js` — иконки одной строкой (собирается из `icons/*.svg` скриптом `build_icons.py`).
* Плашки на сайтах и подсказка по ссылке рисуются в Shadow DOM (`banner.js`, `hover.js`) и берут шрифт
  из файлов расширения под именем «PG Onest», чтобы не влиять на шрифты сайта.
