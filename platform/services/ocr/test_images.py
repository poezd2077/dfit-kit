import io
import unittest
from PIL import Image,ImageDraw,PngImagePlugin
import ocr

def fixture():
    image=Image.new('RGB',(180,140),'#537d94');d=ImageDraw.Draw(image)
    d.ellipse((16,20,115,120),fill='#dd8b3a');d.rectangle((88,10,150,60),fill='white');d.polygon([(22,120),(160,105),(145,30)],fill='#133249');d.line((0,0,180,140),fill='black',width=4)
    return image

def saved(image,kind='PNG',**options):
    out=io.BytesIO();image.save(out,format=kind,**options);return out.getvalue()

def distance(a,b):return sum(x!=y for x,y in zip(a,b))
class ImageTests(unittest.TestCase):
    def test_resize_compression_metadata_and_unrelated_images(self):
        engine=ocr.Engine();original=fixture();meta=PngImagePlugin.PngInfo();meta.add_text('private','not-in-result')
        a=engine.fingerprint(saved(original,pnginfo=meta),'image/png');b=engine.fingerprint(saved(original),'image/png');self.assertEqual(a,b);self.assertNotIn('private',str(a));self.assertTrue(a['informative'])
        c=engine.fingerprint(saved(original.resize((90,70)),'JPEG',quality=88),'image/jpeg');self.assertLessEqual(distance(a['phash'],c['phash']),8);self.assertLessEqual(distance(a['dhash'],c['dhash']),10)
        other=Image.new('RGB',(180,140),'white');d=ImageDraw.Draw(other)
        for y in range(0,140,12):d.rectangle((0,y,180,y+4),fill='black')
        different=engine.fingerprint(saved(other),'image/png');self.assertTrue(distance(a['phash'],different['phash'])>8 or distance(a['dhash'],different['dhash'])>10)
    def test_uniform_animated_corrupt_and_large_inputs(self):
        engine=ocr.Engine();flat=engine.fingerprint(saved(Image.new('RGB',(30,30),'white')),'image/png');self.assertFalse(flat['informative'])
        animated=io.BytesIO();fixture().save(animated,format='PNG',save_all=True,append_images=[Image.new('RGB',(180,140),'black')],duration=100,loop=0)
        for data,mime in [(b'bad','image/png'),(animated.getvalue(),'image/png'),(b'not-pdf','application/pdf')]:
            with self.assertRaises(ocr.ApiError):engine.fingerprint(data,mime)
        with self.assertRaises(ocr.ApiError):engine.fingerprint(b'x'*(ocr.MAX_FILE+1),'image/png')
if __name__=='__main__':unittest.main()
