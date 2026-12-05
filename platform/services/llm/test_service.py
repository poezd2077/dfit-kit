import json
import threading
import time
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import service


class Provider(BaseHTTPRequestHandler):
    def do_GET(self):
        self.answer()

    def do_POST(self):
        self.answer()

    def answer(self):
        raw = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        self.server.requests.append((self.command, self.path, dict(self.headers), json.loads(raw) if raw else None))
        time.sleep(self.server.delay if self.path == '/api/generate' else 0)
        result = self.server.catalog if self.path == '/api/tags' else self.server.result
        data = result if isinstance(result, bytes) else json.dumps(result).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return 'http://127.0.0.1:%d' % server.server_port


class LlmTests(unittest.TestCase):
    def setUp(self):
        self.provider = ThreadingHTTPServer(('127.0.0.1', 0), Provider)
        self.provider.requests = []
        self.provider.catalog = {'models': [{'name': 'test:small', 'size': 123}]}
        self.provider.result = {'response': 'Тестовый ответ', 'done': True, 'done_reason': 'stop'}
        self.provider.delay = 0
        self.runtime = service.Runtime(start(self.provider), timeout=.1)
        self.server = service.Server(('127.0.0.1', 0), 'test-token', self.runtime)
        self.url = start(self.server)
        self.body = {'model': 'test:small', 'prompt': 'Тестовое поручение', 'language': 'ru', 'max_tokens': 300}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.provider.shutdown()
        self.provider.server_close()

    def call(self, path, body=None, token='test-token'):
        request = service.urllib.request.Request(self.url + path,
            None if body is None else json.dumps(body).encode(), {'X-Service-Token': token})
        try:
            with service.HTTP.open(request, timeout=2) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def test_health_auth_and_empty_token(self):
        self.assertEqual(self.call('/api/v1/health', token='')[0], 200)
        for token in ['', 'wrong']:
            self.assertEqual(self.call('/api/v1/models', token=token)[0], 401)
            self.assertEqual(self.call('/api/v1/generate', self.body, token)[0], 401)
            self.assertEqual(self.call('/api/v1/models/management', token=token)[0], 401)
            self.assertEqual(self.call('/api/v1/models/actions', {'action': 'install', 'model': 'qwen3:0.6b'}, token)[0], 401)
        self.server.token = ''
        self.assertEqual(self.call('/api/v1/models')[0], 401)
        self.assertEqual(self.provider.requests, [])

    def test_isolated_generation_and_cancel_before_start(self):
        self.runtime.timeout=2
        status,result=self.call('/api/v1/jobs/execute',{'id':'job-test','body':self.body})
        self.assertEqual(status,200,result)
        self.assertEqual(result['text'],'Тестовый ответ')
        self.assertNotIn('X-Service-Token',self.provider.requests[-1][2])
        self.assertEqual(self.call('/api/v1/jobs/cancel',{'id':'late'})[0],200)
        before=len(self.provider.requests)
        self.assertEqual(self.call('/api/v1/jobs/execute',{'id':'late','body':self.body})[0],409)
        self.assertEqual(len(self.provider.requests),before)
        self.assertEqual(self.call('/api/v1/jobs/cancel',{'id':'unauthorized'},token='')[0],401)

    def test_catalog_and_provider_failure_leave_service_alive(self):
        _, reply = self.call('/api/v1/models')
        self.assertTrue(reply['runtime_up'])
        self.assertEqual(reply['models'][0]['name'], 'test:small')
        self.provider.catalog = {'wrong': []}
        _, reply = self.call('/api/v1/models')
        self.assertFalse(reply['runtime_up'])
        self.assertTrue(reply['runtime_configured'])
        self.runtime.url = ''
        _, reply = self.call('/api/v1/models')
        self.assertFalse(reply['runtime_configured'])
        self.assertEqual(self.call('/api/v1/health')[0], 200)

    def test_generate_contract_no_token_forwarding(self):
        status, result = self.call('/api/v1/generate', self.body)
        self.assertEqual(status, 200)
        self.assertEqual(result['text'], 'Тестовый ответ')
        self.assertEqual(result['model'], 'test:small')
        self.assertFalse(result['truncated'])
        method, path, headers, body = self.provider.requests[-1]
        self.assertEqual((method, path), ('POST', '/api/generate'))
        self.assertNotIn('X-Service-Token', headers)
        self.assertNotIn('Authorization', headers)
        self.assertFalse(body['stream'])
        self.assertEqual(body['keep_alive'], 30)
        self.assertEqual(body['options']['num_thread'], 2)
        self.assertEqual(body['options']['num_ctx'], 8192)
        self.assertEqual(body['options']['num_predict'], 300)
        self.provider.result['done_reason'] = 'length'
        self.assertTrue(self.call('/api/v1/generate', self.body)[1]['truncated'])

    def test_json_output_and_remote_alias_are_blocked_before_generation(self):
        self.assertEqual(self.call('/api/v1/generate', {**self.body, 'json_output': True})[0], 200)
        self.assertEqual(self.provider.requests[-1][3]['format'], 'json')
        self.provider.catalog = {'models': [{'name': 'test:small', 'size': 123, 'remote_host': 'https://invalid.test', 'remote_model': 'upstream'}]}
        before = sum(r[0] == 'POST' for r in self.provider.requests)
        self.assertEqual(self.call('/api/v1/generate', self.body)[0], 400)
        self.assertEqual(sum(r[0] == 'POST' for r in self.provider.requests), before)

    def test_validation_before_provider_request(self):
        for field, value in [('model', '../bad name'), ('prompt', ''), ('prompt', 'x' * 20001),
                             ('max_tokens', 0), ('max_tokens', 4097), ('max_tokens', True), ('language', 'de')]:
            with self.subTest(field=field, value=str(value)[:20]):
                status, reply = self.call('/api/v1/generate', {**self.body, field: value})
                self.assertEqual(status, 400)
                self.assertFalse(reply['success'])
        self.assertEqual(self.call('/api/v1/generate', {**self.body, 'url': 'http://invalid.test'})[0], 400)
        self.assertEqual(self.provider.requests, [])

    def test_unknown_cloud_model_and_busy(self):
        self.assertEqual(self.call('/api/v1/generate', {**self.body, 'model': 'missing:tag'})[0], 400)
        self.provider.catalog = {'models': [{'name': 'test:cloud', 'size': 1}]}
        self.assertEqual(self.call('/api/v1/generate', {**self.body, 'model': 'test:cloud'})[0], 400)
        self.runtime.slots.acquire()
        self.runtime.slots.acquire()
        self.assertEqual(self.call('/api/v1/generate', self.body)[0], 429)
        self.runtime.slots.release()
        self.runtime.slots.release()
        self.assertFalse(any(r[0] == 'POST' for r in self.provider.requests))

    def test_timeout_bad_responses_and_slot_release(self):
        self.provider.delay = .2
        status, reply = self.call('/api/v1/generate', self.body)
        self.assertEqual((status, reply['error']['code']), (504, 'timeout'))
        self.provider.delay = 0
        for result in [b'not-json', {'response': '', 'done': True}, {'response': 'partial', 'done': False}, b'x' * (service.MAX_RESPONSE + 1)]:
            self.provider.result = result
            self.assertIn(self.call('/api/v1/generate', self.body)[0], (502, 503))
        self.provider.result = {'response': 'Восстановлен', 'done': True}
        self.assertEqual(self.call('/api/v1/generate', self.body)[0], 200)

    def test_registration_and_redirect_rejection(self):
        self.provider.result = {'success': True}
        self.assertTrue(service.register_once('http://127.0.0.1:%d' % self.provider.server_port, self.url, 'test-token'))
        _, path, headers, body = self.provider.requests[-1]
        self.assertEqual(path, '/api/v1/internal/services/register')
        self.assertEqual(headers['X-Service-Token'], 'test-token')
        self.assertEqual(body['name'], 'llm-service')
        self.assertEqual(body['url'], self.url)
        self.assertIsNone(service.NoRedirect().redirect_request(None, None, None, None, None, None))

    def test_unsupported_method_has_uniform_error_and_requires_token(self):
        for token, expected in [('', 401), ('test-token', 405)]:
            request = service.urllib.request.Request(self.url + '/api/v1/models',
                method='PUT', headers={'X-Service-Token': token})
            with self.assertRaises(urllib.error.HTTPError) as caught:
                service.HTTP.open(request, timeout=2)
            with caught.exception as error:
                self.assertEqual(error.code, expected)
                self.assertFalse(json.load(error)['success'])

    def test_body_limits_and_json_object(self):
        request = service.urllib.request.Request(self.url + '/api/v1/generate', b'x' * (service.MAX_BODY + 1), {'X-Service-Token': 'test-token'})
        with self.assertRaises(urllib.error.HTTPError) as caught:
            service.HTTP.open(request, timeout=2)
        with caught.exception as error:
            self.assertEqual(error.code, 413)
            self.assertFalse(json.load(error)['success'])
        self.assertEqual(self.call('/api/v1/generate', [1, 2])[0], 400)
        self.assertEqual(self.provider.requests, [])


if __name__ == '__main__':
    unittest.main()
