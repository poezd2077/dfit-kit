# username-generation-guide (vendored)

Источник: https://github.com/soxoj/username-generation-guide (автор soxoj, автор Maigret), коммит `1994ae1f31ca012e698a520ff303a58772fd0dbe`, скачано 19.11.2026.
Лицензия: Apache-2.0 (LICENSE); `generate_by_real_info.py` — MIT (pixelbubble, заголовок в файле).

Файлы не изменены. Используются из `services/osint/username_candidates.py`:
- `transform_username.load_rules` и `process_rules` с правилами `rules/impersonation.rule` и `rules/printable-leetspeak.rule` — варианты ника (двойники);
- схемы из `generate_by_real_info.py` (функция там интерактивная, через `input()`) повторены в `username_candidates.py` с указанием источника.
