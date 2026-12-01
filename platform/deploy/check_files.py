#!/usr/bin/env python3
"""Проверка копий и диска для cron. Никаких изменений файлов и обращений наружу."""
import os
from pathlib import Path
import re
import shutil
import time


def check(root, database="tip", now=None, usage=None):
    if not re.fullmatch(r"[a-zA-Z0-9_]+", database):
        return ["ОШИБКА: неверное имя базы для проверки копий"]
    now = time.time() if now is None else now
    errors = []
    try:
        copies = list((root / "backups").glob(f"{database}-*.sql.gz")) + list((root / "backups").glob(f"{database}-*.sql.gz.age"))
        valid = [p.stat().st_mtime for p in copies if p.is_file() and p.stat().st_size > 0]
        if not valid:
            errors.append("ОШИБКА: нет непустой резервной копии")
        elif now - max(valid) >= 26 * 3600:
            errors.append("ОШИБКА: последняя резервная копия старше 26 часов")
    except OSError:
        errors.append("ОШИБКА: не удалось прочитать резервные копии")
    try:
        disk = shutil.disk_usage(root) if usage is None else usage
        if disk.free / disk.total <= 0.10:
            errors.append("ОШИБКА: свободно не больше 10% диска")
    except (OSError, ZeroDivisionError):
        errors.append("ОШИБКА: не удалось проверить свободное место")
    return errors


if __name__ == "__main__":
    failures = check(Path(__file__).resolve().parent.parent, os.environ.get("TIP_CHECK_DATABASE", "tip"))
    print("\n".join(failures) if failures else "OK: резервная копия и свободное место")
    raise SystemExit(bool(failures))
