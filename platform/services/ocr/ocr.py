"""Локальный OCR: Tesseract и Poppler с ограничениями ресурсов."""
import os
import json
import sys
import importlib.util
import re
import shutil
import signal
import struct
import subprocess
import tempfile
import time
from pathlib import Path

MAX_FILE = 5 * 1024 * 1024
MAX_PAGES = 5
MAX_PIXELS = 20_000_000
MAX_TEXT = 50_000
LANGUAGES = {'ru': ['rus', 'eng'], 'kk': ['kaz', 'rus', 'eng'], 'en': ['eng']}
TOOLS = ['tesseract', 'pdfinfo', 'pdftoppm', 'prlimit']


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


class Engine:
    def __init__(self, tessdata=None):
        fallback = Path(__file__).resolve().parents[2] / 'data/ocr/tessdata'
        selected = Path(tessdata).expanduser() if tessdata else (fallback if fallback.is_dir() else None)
        self.tessdata = str(selected.resolve()) if selected else None

    def tess_args(self):
        return ['--tessdata-dir', self.tessdata] if self.tessdata else []

    def capabilities(self):
        missing = [tool for tool in TOOLS if not shutil.which(tool)]
        packs = []
        if 'tesseract' not in missing:
            try:
                result = subprocess.run(['tesseract', '--list-langs', *self.tess_args()], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, timeout=3, check=True)
                packs = result.stdout.decode('utf-8', errors='replace').splitlines()[1:]
            except (OSError, subprocess.SubprocessError):
                pass
        return {'available': not missing, 'languages': [lang for lang, required in LANGUAGES.items() if set(required) <= set(packs)],
                'faces_available': bool(shutil.which('prlimit')) and all(importlib.util.find_spec(name) is not None for name in ['cv2', 'PIL']),
                'missing_tools': missing, 'max_file_bytes': MAX_FILE, 'max_pages': MAX_PAGES, 'max_text_chars': MAX_TEXT}

    def run(self, args, directory, deadline, memory_limit=1073741824):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ApiError(504, 'timeout', 'Истекло время распознавания')
        command = ['prlimit', '--as=' + str(memory_limit), '--cpu=20', '--fsize=33554432', '--', *args]
        env = {**os.environ, 'LC_ALL': 'C', 'OMP_THREAD_LIMIT': '1', 'OPENBLAS_NUM_THREADS': '1', 'MKL_NUM_THREADS': '1', 'TMPDIR': directory, 'HOME': directory}
        with tempfile.TemporaryFile(dir=directory) as output:
            try:
                process = subprocess.Popen(command, stdout=output, stderr=subprocess.DEVNULL, cwd=directory,
                                           env=env, start_new_session=True)
            except OSError:
                raise ApiError(503, 'ocr_unavailable', 'Инструменты OCR недоступны') from None
            try:
                process.wait(timeout=min(30, remaining))
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise ApiError(504, 'timeout', 'Истекло время распознавания') from None
            if process.returncode:
                raise ApiError(422, 'invalid_document', 'Файл повреждён, защищён или превышает ограничения OCR')
            output.seek(0)
            raw = output.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ApiError(422, 'text_too_large', 'Результат OCR слишком большой')
            return raw.decode('utf-8', errors='replace')

    def extract(self, data, mime, language):
        if language not in LANGUAGES:
            raise ApiError(400, 'bad_request', 'Язык OCR: ru, kk или en')
        if not data or len(data) > MAX_FILE:
            raise ApiError(413, 'file_too_large', 'Файл должен быть от 1 байта до 5 МиБ')
        validate_file(data, mime)
        caps = self.capabilities()
        if not caps['available'] or language not in caps['languages']:
            raise ApiError(503, 'ocr_unavailable', 'Не установлены инструменты OCR или выбранные языковые данные')
        deadline = time.monotonic() + 60
        with tempfile.TemporaryDirectory(prefix='tip-ocr-') as directory:
            root = Path(directory)
            source = root / ('input.pdf' if mime == 'application/pdf' else 'input.image')
            source.write_bytes(data)
            images = [source]
            if mime == 'application/pdf':
                info = self.run(['pdfinfo', str(source)], directory, deadline)
                match = re.search(r'^Pages:\s+(\d+)\s*$', info, re.M)
                if not match or re.search(r'^Encrypted:\s+yes', info, re.M):
                    raise ApiError(422, 'invalid_document', 'Не удалось прочитать PDF или он защищён')
                count = int(match.group(1))
                if not 1 <= count <= MAX_PAGES:
                    raise ApiError(422, 'too_many_pages', 'PDF должен содержать от 1 до 5 страниц; страницы не обрезаются')
                images = []
                for page in range(1, count + 1):
                    prefix = root / ('page-%d' % page)
                    self.run(['pdftoppm', '-f', str(page), '-l', str(page), '-scale-to', '2200', '-singlefile',
                              '-png', str(source), str(prefix)], directory, deadline)
                    images.append(prefix.with_suffix('.png'))
            pages = []
            for number, image in enumerate(images, 1):
                text = self.run(['tesseract', str(image), 'stdout', *self.tess_args(), '-l', '+'.join(LANGUAGES[language]),
                                 '--psm', '3'], directory, deadline)
                text = ''.join(c for c in text if c.isprintable() or c in '\n\t').strip()
                pages.append({'page': number, 'text': text})
                if sum(len(p['text']) for p in pages) + 2 * (len(pages) - 1) > MAX_TEXT:
                    raise ApiError(422, 'text_too_large', 'Результат больше 50000 символов; текст не обрезается')
            return {'pages': pages, 'text': '\n\n'.join(p['text'] for p in pages).strip(), 'language': language}

    def fingerprint(self,data,mime):
        if mime not in ('image/png','image/jpeg'):
            raise ApiError(415,'unsupported_file','Для сравнения нужен PNG или JPEG')
        if not data or len(data)>MAX_FILE:
            raise ApiError(413,'file_too_large','Файл должен быть от 1 байта до 5 МиБ')
        validate_file(data,mime)
        with tempfile.TemporaryDirectory(prefix='tip-image-') as directory:
            source=Path(directory)/'input.image';source.write_bytes(data)
            raw=self.run([sys.executable,str(Path(__file__).with_name('image_worker.py')),str(source)],directory,time.monotonic()+15,memory_limit=2147483648)
            try:result=json.loads(raw)
            except ValueError:raise ApiError(502,'invalid_result','Неверный отпечаток изображения') from None
            if result.get('success') is not True:
                raise ApiError(422,'invalid_image','Изображение повреждено, анимировано или превышает ограничения')
            return {k:v for k,v in result.items() if k!='success'}

    def faces(self, data, mime, action, regions=None, mode='blur'):
        if mime not in ('image/png', 'image/jpeg'):
            raise ApiError(415, 'unsupported_file', 'Для скрытия лиц нужен PNG или JPEG')
        if not data or len(data) > MAX_FILE:
            raise ApiError(413, 'file_too_large', 'Файл должен быть от 1 байта до 5 МиБ')
        validate_file(data, mime)
        if action not in ('detect', 'redact') or mode not in ('blur', 'mask'):
            raise ApiError(400, 'bad_request', 'Неверный способ обработки изображения')
        if action == 'redact' and (not isinstance(regions, list) or not 1 <= len(regions) <= 100):
            raise ApiError(400, 'bad_request', 'Выделите от 1 до 100 областей')
        if not self.capabilities()['faces_available']:
            raise ApiError(503, 'faces_unavailable', 'Не установлены зависимости обработки лиц')
        with tempfile.TemporaryDirectory(prefix='tip-faces-') as directory:
            root = Path(directory)
            source, options, output = root/'input.image', root/'request.json', root/'redacted.png'
            source.write_bytes(data)
            options.write_text(json.dumps({'action': action, 'regions': regions, 'mode': mode}))
            raw = self.run([sys.executable, str(Path(__file__).with_name('faces_worker.py')), str(source), str(options), str(output)],
                           directory, time.monotonic() + 30, memory_limit=2147483648)
            try:
                result = json.loads(raw)
            except ValueError:
                raise ApiError(502, 'invalid_result', 'Не удалось прочитать результат обработки изображения') from None
            if not result.get('success'):
                status = 503 if result.get('error') == 'detector_unavailable' else 422
                raise ApiError(status, 'faces_error', 'Проверьте изображение и выделенные области; обработка не выполнена')
            if action == 'redact':
                if not output.exists() or output.stat().st_size > 32 * 1024 * 1024:
                    raise ApiError(422, 'image_too_large', 'Обработанное изображение слишком большое')
                return output.read_bytes()
            return {key: result[key] for key in ['width', 'height', 'faces']}


def validate_file(data, mime):
    if mime == 'application/pdf':
        if data.startswith(b'%PDF-'):
            return
    elif mime == 'image/png' and len(data) >= 33 and data.startswith(b'\x89PNG\r\n\x1a\n') and data[12:16] == b'IHDR':
        width, height = struct.unpack('>II', data[16:24])
        return validate_pixels(width, height)
    elif mime == 'image/jpeg' and data.startswith(b'\xff\xd8\xff'):
        position = 2
        while position + 4 <= len(data):
            if data[position] != 255:
                break
            while position < len(data) and data[position] == 255:
                position += 1
            if position >= len(data):
                break
            marker = data[position]
            position += 1
            if marker in (0xDA, 0xD9):
                break
            if position + 2 > len(data):
                break
            size = int.from_bytes(data[position:position + 2], 'big')
            if size < 2 or position + size > len(data):
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF) and size >= 8:
                height, width = struct.unpack('>HH', data[position + 3:position + 7])
                return validate_pixels(width, height)
            position += size
    raise ApiError(415, 'unsupported_file', 'Нужен PDF, PNG или JPEG с корректной сигнатурой')


def validate_pixels(width, height):
    if not width or not height or width * height > MAX_PIXELS or max(width, height) > 20000:
        raise ApiError(422, 'image_too_large', 'Изображение: не больше 20 млн пикселей и 20000 пикселей по стороне')
