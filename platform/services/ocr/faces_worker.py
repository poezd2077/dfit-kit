"""Изолированная обработка областей изображения; идентификации людей нет."""
import json
import sys
import warnings
from pathlib import Path

from PIL import Image, ImageFilter, ImageOps

from ocr import MAX_PIXELS, validate_pixels

Image.MAX_IMAGE_PIXELS = MAX_PIXELS
warnings.simplefilter('error', Image.DecompressionBombWarning)


class FaceError(Exception):
    pass


def load_image(path):
    with Image.open(path) as source:
        if source.format not in ('PNG', 'JPEG') or getattr(source, 'n_frames', 1) != 1:
            raise FaceError('invalid_image')
        validate_pixels(*source.size)
        source = ImageOps.exif_transpose(source)
        foreground = source.convert('RGBA')
        background = Image.new('RGBA', foreground.size, (255, 255, 255, 255))
        image = Image.alpha_composite(background, foreground).convert('RGB')
        image.info.clear()
        return image


def regions_valid(regions, width, height):
    return isinstance(regions, list) and 0 < len(regions) <= 100 and all(
        isinstance(r, list) and len(r) == 4 and all(type(n) is int for n in r)
        and r[0] >= 0 and r[1] >= 0 and r[2] >= 4 and r[3] >= 4
        and r[0] + r[2] <= width and r[1] + r[3] <= height for r in regions)


def redact(image, regions, mode):
    if mode not in ('blur', 'mask') or not regions_valid(regions, *image.size):
        raise FaceError('invalid_regions')
    for x, y, width, height in regions:
        box = (x, y, x + width, y + height)
        if mode == 'mask':
            image.paste((0, 0, 0), box)
        else:
            crop = image.crop(box)
            small = crop.resize((max(1, min(8, width // 18)), max(1, min(8, height // 18))), Image.Resampling.BOX)
            hidden = small.resize(crop.size, Image.Resampling.BILINEAR).filter(ImageFilter.GaussianBlur(max(6, min(width, height) / 8)))
            image.paste(hidden, box)
    image.info.clear()
    return image


def detect(image):
    import cv2
    import numpy as np
    cv2.setNumThreads(1)
    ratio = min(1, 1280 / max(image.size))
    resized = image.resize((max(1, round(image.width * ratio)), max(1, round(image.height * ratio))))
    gray = cv2.cvtColor(np.asarray(resized), cv2.COLOR_RGB2GRAY)
    gray = cv2.equalizeHist(gray)
    boxes = []
    for name, mirrored in [('haarcascade_frontalface_default.xml', False), ('haarcascade_profileface.xml', False), ('haarcascade_profileface.xml', True)]:
        detector = cv2.CascadeClassifier(str(Path(cv2.data.haarcascades) / name))
        if detector.empty():
            raise FaceError('detector_unavailable')
        frame = cv2.flip(gray, 1) if mirrored else gray
        for x, y, width, height in detector.detectMultiScale(frame, scaleFactor=1.1, minNeighbors=5, minSize=(24, 24)):
            if mirrored:
                x = gray.shape[1] - x - width
            left = max(0, int((int(x) - int(width) * .2) / ratio))
            top = max(0, int((int(y) - int(height) * .2) / ratio))
            right = min(image.width, int((int(x) + int(width) * 1.2) / ratio) + 1)
            bottom = min(image.height, int((int(y) + int(height) * 1.2) / ratio) + 1)
            if right - left < 4 or bottom - top < 4:
                continue
            new = [left, top, right - left, bottom - top]
            # Объединение перекрывающихся срабатываний сохраняет всю скрываемую область.
            for previous in boxes:
                intersection = max(0, min(right, previous[0] + previous[2]) - max(left, previous[0])) * max(0, min(bottom, previous[1] + previous[3]) - max(top, previous[1]))
                if intersection / min(new[2] * new[3], previous[2] * previous[3]) >= .5:
                    x0, y0 = min(left, previous[0]), min(top, previous[1])
                    previous[:] = [x0, y0, max(right, previous[0] + previous[2]) - x0, max(bottom, previous[1] + previous[3]) - y0]
                    break
            else:
                boxes.append(new)
    if len(boxes) > 100:
        raise FaceError('too_many_regions')
    return boxes


def main():
    try:
        source, options, output = map(Path, sys.argv[1:])
        request = json.loads(options.read_text())
        image = load_image(source)
        if request['action'] == 'detect':
            result = {'width': image.width, 'height': image.height, 'faces': detect(image)}
        elif request['action'] == 'redact':
            redact(image, request['regions'], request['mode']).save(output, format='PNG')
            result = {'written': True}
        else:
            raise FaceError('invalid_regions')
        print(json.dumps({'success': True, **result}))
    except FaceError as error:
        print(json.dumps({'success': False, 'error': str(error)}))
    except Exception:
        # Ни содержимое файла, ни EXIF, ни исключения декодера не журналируются.
        print(json.dumps({'success': False, 'error': 'invalid_image'}))


if __name__ == '__main__':
    main()
