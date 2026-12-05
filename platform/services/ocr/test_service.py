import json
import threading
import unittest
import urllib.request
import urllib.error
from unittest.mock import Mock

import service


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.engine = Mock()
        self.engine.capabilities.return_value = {'available': True, 'languages': ['en']}
        self.engine.extract.return_value = {'text': 'TEXT', 'pages': [{'page': 1, 'text': 'TEXT'}], 'language': 'en'}
        self.server = service.Server(('127.0.0.1', 0), 'test-token', self.engine)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = 'http://127.0.0.1:%d' % self.server.server_port

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, path, data=None, token='test-token', mime='image/png', extra=None):
        request = urllib.request.Request(self.url + path, data,
            {'X-Service-Token': token, 'Content-Type': mime, 'X-OCR-Language': 'en', **(extra or {})})
        try:
            response = service.HTTP.open(request, timeout=3)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def test_health_and_token_before_engine(self):
        self.assertEqual(self.call('/api/v1/health', token='')[0], 200)
        self.assertEqual(self.call('/api/v1/capabilities', token='')[0], 401)
        self.assertEqual(self.call('/api/v1/extract', b'file', token='wrong')[0], 401)
        self.engine.extract.assert_not_called()
        self.engine.capabilities.assert_not_called()

    def test_binary_body_and_language_are_forwarded_to_engine(self):
        status, reply = self.call('/api/v1/extract', b'PNG bytes')
        self.assertEqual(status, 200)
        self.assertEqual(reply['text'], 'TEXT')
        self.engine.extract.assert_called_once_with(b'PNG bytes', 'image/png', 'en')

    def test_fingerprint_binary_auth(self):
        self.engine.fingerprint.return_value={'algorithm':'tip-image-v1'}
        self.assertEqual(self.call('/api/v1/images/fingerprint',b'image',token='')[0],401)
        self.engine.fingerprint.assert_not_called()
        status,reply=self.call('/api/v1/images/fingerprint',b'image')
        self.assertEqual(status,200);self.assertEqual(reply['algorithm'],'tip-image-v1')
        self.engine.fingerprint.assert_called_once_with(b'image','image/png')

    def test_audio_endpoints_require_token_and_forward_bound_job(self):
        self.server.audio=Mock()
        self.server.audio.capabilities.return_value={'available':True}
        self.server.audio.transcribe.return_value={'text':'Речь'}
        self.assertEqual(self.call('/api/v1/audio/capabilities',token='')[0],401)
        self.assertEqual(self.call('/api/v1/audio/transcribe',b'audio',token='')[0],401)
        status,body=self.call('/api/v1/audio/transcribe',b'audio',mime='audio/wav',extra={'X-Audio-Language':'kk','X-Job-ID':'tip-job-1','X-Audio-Model':'a'*64})
        self.assertEqual(status,200);self.assertEqual(body['text'],'Речь')
        self.server.audio.transcribe.assert_called_once_with(b'audio','audio/wav','kk','tip-job-1','a'*64)
        self.server.audio.cancel.return_value={'success':True}
        self.assertEqual(self.call('/api/v1/audio/cancel',json.dumps({'id':'tip-job-1'}).encode())[0],200)
        self.server.audio.cancel.assert_called_once_with('tip-job-1')

    def test_size_busy_and_failures_have_uniform_json(self):
        self.assertEqual(self.call('/api/v1/extract', b'x', extra={'Content-Length': str(service.MAX_BODY + 1)})[0], 413)
        self.server.slots.acquire()
        self.server.slots.acquire()
        self.assertEqual(self.call('/api/v1/extract', b'file')[0], 429)
        self.server.slots.release()
        self.server.slots.release()
        self.engine.extract.side_effect = service.ApiError(504, 'timeout', 'Истекло время')
        status, reply = self.call('/api/v1/extract', b'file')
        self.assertEqual(status, 504)
        self.assertFalse(reply['success'])
        self.engine.extract.side_effect = None
        self.assertEqual(self.call('/api/v1/extract', b'file')[0], 200)

    def test_faces_require_token_and_redaction_returns_png_not_json(self):
        self.assertEqual(self.call('/api/v1/faces/detect', b'file', token='')[0], 401)
        self.engine.faces.return_value = {'width': 20, 'height': 20, 'faces': [[1, 1, 10, 10]]}
        status, result = self.call('/api/v1/faces/detect', b'file')
        self.assertEqual(status, 200)
        self.assertEqual(result['faces'], [[1, 1, 10, 10]])
        self.engine.faces.return_value = b'\x89PNG\r\n\x1a\nresult'
        request = urllib.request.Request(self.url + '/api/v1/faces/redact', b'file',
            {'X-Service-Token': 'test-token', 'Content-Type': 'image/png',
             'X-Face-Regions': '[[1,1,10,10]]', 'X-Face-Mode': 'mask'})
        with service.HTTP.open(request, timeout=3) as response:
            self.assertEqual(response.headers['Content-Type'], 'image/png')
            self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertTrue(response.read().startswith(b'\x89PNG'))
        self.engine.faces.assert_called_with(b'file', 'image/png', 'redact', [[1, 1, 10, 10]], 'mask')


if __name__ == '__main__':
    unittest.main()
