import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image, ImageDraw, PngImagePlugin

import ocr
import faces_worker


def fixture():
    image = Image.new('RGB', (160, 120), (20, 60, 90))
    draw = ImageDraw.Draw(image)
    for x in range(40, 120):
        draw.line((x, 30, x, 90), fill=(255, 255, 255) if x % 2 else (0, 0, 0))
    metadata = PngImagePlugin.PngInfo()
    metadata.add_text('private', 'TEST-METADATA-NOT-FOR-EXPORT')
    output = io.BytesIO()
    image.save(output, format='PNG', pnginfo=metadata)
    return output.getvalue()


class FaceTests(unittest.TestCase):
    def test_real_worker_mask_preserves_outside_pixels_and_removes_metadata(self):
        engine = ocr.Engine()
        output = engine.faces(fixture(), 'image/png', 'redact', [[40, 30, 80, 60]], 'mask')
        image = Image.open(io.BytesIO(output))
        self.assertEqual(image.getpixel((50, 40)), (0, 0, 0))
        self.assertEqual(image.getpixel((10, 10)), (20, 60, 90))
        self.assertNotIn('private', image.info)
        self.assertNotIn(b'TEST-METADATA', output)

    def test_strong_blur_reduces_pattern_and_does_not_change_other_pixels(self):
        engine = ocr.Engine()
        output = engine.faces(fixture(), 'image/png', 'redact', [[40, 30, 80, 60]], 'blur')
        image = Image.open(io.BytesIO(output))
        values = [image.getpixel((x, 45))[0] for x in range(55, 105)]
        self.assertLess(max(values) - min(values), 20)
        self.assertEqual(image.getpixel((10, 10)), (20, 60, 90))

    def test_real_classifier_loads_and_bounds_are_valid(self):
        engine = ocr.Engine()
        result = engine.faces(fixture(), 'image/png', 'detect')
        self.assertEqual((result['width'], result['height']), (160, 120))
        for x, y, w, h in result['faces']:
            self.assertGreaterEqual(x, 0)
            self.assertGreaterEqual(y, 0)
            self.assertLessEqual(x + w, 160)
            self.assertLessEqual(y + h, 120)

    def test_orientation_and_transparency_are_normalized(self):
        engine = ocr.Engine()
        source = Image.new('RGB', (80, 40), (10, 20, 30))
        exif = Image.Exif()
        exif[274] = 6
        raw = io.BytesIO()
        source.save(raw, format='JPEG', exif=exif)
        result = engine.faces(raw.getvalue(), 'image/jpeg', 'detect')
        self.assertEqual((result['width'], result['height']), (40, 80))
        output = engine.faces(raw.getvalue(), 'image/jpeg', 'redact', [[0, 0, 20, 20]], 'mask')
        redacted = Image.open(io.BytesIO(output))
        self.assertEqual(redacted.size, (40, 80))
        self.assertFalse(redacted.getexif())
        transparent = Image.new('RGBA', (20, 20), (255, 0, 0, 0))
        raw = io.BytesIO(); transparent.save(raw, format='PNG')
        output = engine.faces(raw.getvalue(), 'image/png', 'redact', [[0, 0, 4, 4]], 'mask')
        redacted = Image.open(io.BytesIO(output))
        self.assertEqual(redacted.getpixel((10, 10)), (255, 255, 255))

    def test_missing_invalid_or_outside_regions_are_rejected(self):
        engine = ocr.Engine()
        for regions in [[], [[0, 0, 0, 20]], [[150, 100, 20, 20]], [[True, 0, 20, 20]], [[0, 0, 20]], [[0, 0, 4, 4]] * 101]:
            with self.subTest(regions=str(regions)[:30]), self.assertRaises(ocr.ApiError):
                engine.faces(fixture(), 'image/png', 'redact', regions, 'mask')

    def test_temp_files_are_deleted_after_failure(self):
        engine = ocr.Engine()
        directories = []
        def fail(args, directory, deadline, **kwargs):
            directories.append(directory)
            raise ocr.ApiError(504, 'timeout', 'Таймаут')
        with patch.object(engine, 'run', side_effect=fail), self.assertRaises(ocr.ApiError):
            engine.faces(fixture(), 'image/png', 'detect')
        self.assertTrue(directories)
        self.assertTrue(all(not Path(directory).exists() for directory in directories))


if __name__ == '__main__':
    unittest.main()
