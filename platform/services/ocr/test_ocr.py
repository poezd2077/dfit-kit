import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ocr


def pdf_fixture():
    stream = b'BT /F1 42 Tf 70 700 Td (TEST OCR 12345) Tj ET'
    objects = [b'<< /Type /Catalog /Pages 2 0 R >>', b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
               b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
               b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
               b'<< /Length %d >>\nstream\n' % len(stream) + stream + b'\nendstream']
    data = b'%PDF-1.4\n'
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(data))
        data += b'%d 0 obj\n' % i + obj + b'\nendobj\n'
    xref = len(data)
    data += b'xref\n0 6\n0000000000 65535 f \n'
    data += b''.join(b'%010d 00000 n \n' % offset for offset in offsets[1:])
    return data + b'trailer << /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % xref


class OcrTests(unittest.TestCase):
    def test_signature_dimensions_and_forged_formats(self):
        png = b'\x89PNG\r\n\x1a\n' + struct.pack('>I', 13) + b'IHDR' + struct.pack('>II', 640, 480) + b'\0' * 9
        ocr.validate_file(png, 'image/png')
        jpeg = b'\xff\xd8\xff\xc0' + struct.pack('>H', 11) + b'\x08' + struct.pack('>HH', 480, 640) + b'\x01\x01\x11\x00'
        ocr.validate_file(jpeg, 'image/jpeg')
        for data, mime in [(b'<script>not image</script>', 'image/png'), (b'%PDF-1.7', 'image/jpeg'), (b'\xff\xd8\xff\x00', 'image/jpeg')]:
            with self.assertRaises(ocr.ApiError):
                ocr.validate_file(data, mime)
        with self.assertRaises(ocr.ApiError) as caught:
            ocr.validate_file(png[:16] + struct.pack('>II', 10000, 10000) + png[24:], 'image/png')
        self.assertEqual(caught.exception.code, 'image_too_large')

    def test_pdf_limit_language_and_size_checked(self):
        engine = ocr.Engine()
        with patch.object(engine, 'capabilities', return_value={'available': True, 'languages': ['en']}), patch.object(engine, 'run', return_value='Pages: 6\nEncrypted: no') as run:
            with self.assertRaises(ocr.ApiError) as caught:
                engine.extract(pdf_fixture(), 'application/pdf', 'en')
            self.assertEqual(caught.exception.code, 'too_many_pages')
            self.assertEqual(run.call_count, 1)
        with self.assertRaises(ocr.ApiError):
            engine.extract(b'x' * (ocr.MAX_FILE + 1), 'image/png', 'en')
        with self.assertRaises(ocr.ApiError):
            engine.extract(pdf_fixture(), 'application/pdf', 'xx')
        with patch.object(engine, 'capabilities', return_value={'available': True, 'languages': ['en']}):
            with self.assertRaises(ocr.ApiError) as caught:
                engine.extract(pdf_fixture(), 'application/pdf', 'kk')
            self.assertEqual(caught.exception.status, 503)

    def test_temp_directory_is_deleted_after_failed_tool(self):
        engine = ocr.Engine()
        directories = []
        def fail(args, directory, deadline):
            directories.append(directory)
            self.assertTrue(Path(directory, 'input.pdf').exists())
            raise ocr.ApiError(422, 'invalid_document', 'Ошибка')
        with patch.object(engine, 'capabilities', return_value={'available': True, 'languages': ['en']}), patch.object(engine, 'run', side_effect=fail):
            with self.assertRaises(ocr.ApiError):
                engine.extract(pdf_fixture(), 'application/pdf', 'en')
        self.assertTrue(directories)
        self.assertTrue(all(not Path(path).exists() for path in directories))

    def test_timeout_kills_process_group_and_does_not_leak_stderr(self):
        engine = ocr.Engine()
        fake = unittest.mock.Mock()
        fake.pid = 123456
        fake.wait.side_effect = [subprocess.TimeoutExpired('tool', 1), 0]
        with tempfile.TemporaryDirectory() as directory, patch('ocr.subprocess.Popen', return_value=fake) as popen, patch('ocr.os.killpg') as kill:
            with self.assertRaises(ocr.ApiError) as caught:
                engine.run(['tool', '/fixed/input'], directory, ocr.time.monotonic() + 1)
            self.assertEqual(caught.exception.status, 504)
            kill.assert_called_once_with(123456, ocr.signal.SIGKILL)
            self.assertEqual(popen.call_args.kwargs['stderr'], subprocess.DEVNULL)
            self.assertIn('--as=1073741824', popen.call_args.args[0])

    def test_pdf_and_image_are_recognized_by_real_native_tools(self):
        engine = ocr.Engine()
        caps = engine.capabilities()
        if not caps['available'] or 'en' not in caps['languages']:
            self.skipTest('Нужны Tesseract eng, Poppler и prlimit; в CI они устанавливаются')
        result = engine.extract(pdf_fixture(), 'application/pdf', 'en')
        self.assertIn('TEST OCR', result['text'])
        self.assertIn('12345', result['text'])
        self.assertEqual(len(result['pages']), 1)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory, 'source.pdf')
            source.write_bytes(pdf_fixture())
            subprocess.run(['pdftoppm', '-singlefile', '-scale-to', '1600', '-png', str(source), str(Path(directory, 'scan'))], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            image = Path(directory, 'scan.png').read_bytes()
            result = engine.extract(image, 'image/png', 'en')
            self.assertIn('TEST OCR', result['text'])


if __name__ == '__main__':
    unittest.main()
