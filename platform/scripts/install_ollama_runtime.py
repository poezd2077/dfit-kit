#!/usr/bin/env python3
"""Установка проверенного официального Ollama для локального CPU-запуска без root."""
import argparse
import hashlib
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

VERSION = 'v0.40.21'
SHA256 = 'cd138f8e33433ad7d5c227859e7dc04f6333e69fb1ad1729da5d972602064d7b'
ROOT = Path(__file__).resolve().parent.parent

def install(archive=None):
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise SystemExit('Этот установщик рассчитан на Linux x86_64. Используйте ./run.sh ai для Docker.')
    if not shutil.which('zstd'):
        raise SystemExit('Для официального архива нужен zstd.')
    data = ROOT / 'data'
    data.mkdir(exist_ok=True)
    bundle = Path(archive) if archive else data / 'ollama-release.tar.zst'
    if archive is None:
        subprocess.run(['curl', '-fL', '--retry', '3', '--connect-timeout', '20', '-C', '-',
                        f'https://github.com/ollama/ollama/releases/download/{VERSION}/ollama-linux-amd64.tar.zst',
                        '-o', str(bundle)], check=True)
    digest = hashlib.file_digest(bundle.open('rb'), 'sha256').hexdigest()
    if digest != SHA256:
        raise SystemExit('SHA-256 архива не совпал. Файлы не установлены; скачайте архив заново.')
    target = data / 'ollama-runtime'
    if target.exists():
        raise SystemExit('Движок уже установлен. Остановите его и перенесите data/ollama-runtime перед заменой.')
    with tempfile.TemporaryDirectory(prefix='ollama-install-', dir=data) as temporary:
        subprocess.run(['tar', '--zstd', '--no-same-owner', '-xf', str(bundle), '-C', temporary,
                        '--exclude=lib/ollama/cuda*', '--exclude=lib/ollama/rocm*',
                        '--exclude=lib/ollama/vulkan*', '--exclude=lib/ollama/mlx*'], check=True)
        if not (Path(temporary) / 'bin/ollama').is_file():
            raise SystemExit('В архиве нет исполняемого файла Ollama.')
        (Path(temporary) / 'TIP_RUNTIME_VERSION').write_text(VERSION + '\n' + SHA256 + '\n')
        Path(temporary).rename(target)
    if archive is None:
        bundle.unlink()
    print('Официальный Ollama установлен в data/ollama-runtime. Запустите ./run.sh, модели — в «Настройках».')

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--archive')
    install(parser.parse_args().archive)
