"""Отпечаток всего изображения, без обнаружения или идентификации лиц."""
import hashlib
import json
import sys
from pathlib import Path
from faces_worker import load_image

ALGORITHM='tip-image-v1'

def fingerprint(path):
    import cv2
    import numpy as np
    cv2.setNumThreads(1)
    image=load_image(path)
    gray=np.asarray(image.convert('L').resize((32,32)),dtype=np.float32)
    coefficients=cv2.dct(gray)[:8,:8].flatten()
    median=float(np.median(coefficients[1:]))
    phash=''.join('1' if v>median else '0' for v in coefficients)
    small=np.asarray(image.convert('L').resize((9,8)),dtype=np.int16)
    dhash=''.join('1' if v else '0' for v in (small[:,1:]>small[:,:-1]).flatten())
    pixels=hashlib.sha256(str(image.size).encode()+b'\0'+image.tobytes()).hexdigest()
    return {'algorithm':ALGORITHM,'phash':phash,'dhash':dhash,'pixels_sha256':pixels,
            'width':image.width,'height':image.height,'informative':float(gray.std())>=8.0}

if __name__=='__main__':
    try:
        print(json.dumps({'success':True,**fingerprint(Path(sys.argv[1]))}))
    except Exception:
        print(json.dumps({'success':False,'error':'invalid_image'}))
