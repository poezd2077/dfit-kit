import json
from io import BytesIO
import threading
import time
import unittest
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import service
from test_service import start


class Provider(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply({"models": self.server.models})

    def do_DELETE(self):
        body = self.body()
        self.server.models = [m for m in self.server.models if m['name'] != body['model']]
        self.reply({})

    def body(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.server.requests.append((self.command, self.path, dict(self.headers), body))
        return body

    def do_POST(self):
        body = self.body()
        if self.path == '/api/show':
            return self.reply({'model_info': {'general.architecture': 'test'}, 'capabilities': ['completion'],
                               **({'remote_host': 'https://invalid.test'} if self.server.remote else {})})
        if self.path == '/api/generate':
            return self.reply({'done': True, 'response': 'OK' if not self.server.bad_generation else ''})
        if self.path != '/api/pull':
            return self.reply({})
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ndjson')
        self.end_headers()
        def event(value):
            self.wfile.write(json.dumps(value).encode() + b'\n')
            self.wfile.flush()
        event({'status': 'pulling layer', 'digest': 'sha256:' + 'a'*64, 'total': 10, 'completed': 5})
        self.server.started.set()
        self.server.release.wait(3)
        if self.server.fail:
            event({'error': 'secret upstream URL must never escape'})
            return
        event({'status': 'pulling layer', 'digest': 'sha256:' + 'a'*64, 'total': 10, 'completed': 10})
        event({'status': 'pulling layer', 'digest': 'sha256:' + 'b'*64, 'total': 5, 'completed': 5})
        if not any(m['name'] == body['model'] for m in self.server.models):
            self.server.models.append({'name': body['model'], 'size': 15, 'digest': 'c'*64})
        event({'status': 'success'})

    def reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class ManagementTests(unittest.TestCase):
    def setUp(self):
        self.provider = ThreadingHTTPServer(('127.0.0.1', 0), Provider)
        self.provider.models = [{'name': 'test:small', 'size': 15, 'digest': 'c'*64}]
        self.provider.requests = []
        self.provider.started, self.provider.release = threading.Event(), threading.Event()
        self.provider.fail = self.provider.remote = self.provider.bad_generation = False
        self.runtime = service.Runtime(start(self.provider), timeout=1)
        self.manager = self.runtime.manager

    def tearDown(self):
        self.provider.release.set()
        self.wait()
        self.provider.shutdown()
        self.provider.server_close()

    def wait(self):
        deadline = time.monotonic() + 5
        while self.manager.busy() and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertFalse(self.manager.busy())
        return self.manager.state()['jobs'][0] if self.manager.state()['jobs'] else None

    def test_stable_operation_id_and_cancellation_before_start(self):
        self.manager.cancel('late')
        with self.assertRaises(service.ApiError) as caught:
            self.manager.start({'action':'verify','model':'test:small','operation_id':'late'})
        self.assertEqual(caught.exception.code,'cancelled')
        job=self.manager.start({'action':'verify','model':'test:small','operation_id':'stable'})
        self.wait()
        previous=len(self.provider.requests)
        again=self.manager.start({'action':'verify','model':'test:small','operation_id':'stable'})
        self.assertEqual(job['id'],again['id'])
        self.assertEqual(len(self.provider.requests),previous)

    def test_cancel_in_progress_prevents_verification(self):
        self.manager.start({'action':'install','model':'qwen3:0.6b','operation_id':'cancel-pull'})
        self.assertTrue(self.provider.started.wait(2))
        # Закрытие потока может ждать заблокированного чтения: освобождаем локальный сервер.
        cancelling=threading.Thread(target=lambda:self.manager.cancel('cancel-pull'))
        cancelling.start()
        self.provider.release.set()
        cancelling.join(3)
        self.assertEqual(self.wait()['state'],'cancelled')
        self.assertFalse(any(path=='/api/generate' for _,path,_,_ in self.provider.requests))

    def test_download_progress_verification_refresh_and_update(self):
        job = self.manager.start({'action': 'install', 'model': 'qwen3:0.6b'})
        self.assertTrue(self.provider.started.wait(2))
        deadline = time.monotonic() + 2
        while self.manager.state()['jobs'][0]['completed'] != 5 and time.monotonic() < deadline:
            time.sleep(.01)
        state = self.manager.state()
        self.assertTrue(state['busy'])
        self.assertEqual((state['jobs'][0]['total'], state['jobs'][0]['completed']), (10, 5))
        self.assertEqual(state['jobs'][0]['id'], job['id'])
        with self.assertRaises(service.ApiError) as caught:
            self.manager.start({'action': 'delete', 'model': 'test:small'})
        self.assertEqual(caught.exception.status, 409)
        with self.assertRaises(service.ApiError):
            self.runtime.generate({'model': 'test:small', 'prompt': 'test', 'language': 'en', 'max_tokens': 64})
        self.provider.release.set()
        done = self.wait()
        self.assertEqual(done['state'], 'succeeded')
        self.assertEqual((done['completed'], done['total']), (15, 15))
        self.assertEqual(done['digest'], 'c'*64)
        self.assertTrue(done['finished_at'])
        for _, _, headers, body in self.provider.requests:
            self.assertNotIn('X-Service-Token', headers)
            self.assertNotIn('Authorization', headers)
            self.assertNotIn('insecure', body)
        self.manager.start({'action': 'update', 'model': 'qwen3:0.6b'})
        self.assertEqual(self.wait()['state'], 'succeeded')
        self.assertEqual(len(self.manager.state()['jobs']), 2)

    def test_failure_is_safe_and_retry_releases_slot(self):
        self.provider.release.set()
        self.provider.fail = True
        self.manager.start({'action': 'install', 'model': 'qwen3:0.6b'})
        done = self.wait()
        self.assertEqual(done['state'], 'failed')
        self.assertNotIn('secret', json.dumps(done))
        self.provider.fail = False
        self.manager.start({'action': 'install', 'model': 'qwen3:0.6b'})
        self.assertEqual(self.wait()['state'], 'succeeded')

    def test_hugging_face_manifest_estimate(self):
        model = "hf.co/author/example-GGUF:Q4_K_M"
        manifest = {
            "schemaVersion": 2,
            "config": {"digest": "sha256:" + "a" * 64, "size": 1},
            "layers": [{"mediaType": "application/vnd.ollama.image.model",
                        "digest": "sha256:" + "b" * 64, "size": 15}],
        }
        with patch.object(self.manager.http, "open", return_value=BytesIO(json.dumps(manifest).encode())) as http:
            self.assertEqual(self.manager.hf_download_size(model), 16)
            request = http.call_args.args[0]
            self.assertEqual(request.full_url, "https://huggingface.co/v2/author/example-GGUF/manifests/Q4_K_M")
            self.assertIsNone(request.get_header("Authorization"))
            for invalid in ("internal.test/author/model:latest", "hf.co/author/../model:latest", "hf.co/author/model:cloud"):
                with self.assertRaises(service.ApiError):
                    self.manager.hf_download_size(invalid)
            http.assert_called_once()

    def test_hugging_face_download_respects_budget_and_becomes_usable(self):
        model = "huggingface.co/author/example-GGUF:latest"
        self.provider.release.set()
        with patch.object(self.manager, "hf_download_size", return_value=16):
            with self.assertRaises(service.ApiError):
                self.manager.start({"action": "install", "model": model})
            self.manager.start({"action": "install", "model": model, "download_limit": 15})
            self.assertEqual(self.wait()["error"]["code"], "model_size_changed")
            self.assertFalse(any(path == "/api/pull" for _, path, _, _ in self.provider.requests))
            self.manager.start({"action": "install", "model": model, "download_limit": 16})
            self.assertEqual(self.wait()["state"], "succeeded")
            self.manager.start({"action": "update", "model": model, "download_limit": 16})
            self.assertEqual(self.wait()["state"], "succeeded")
        self.assertTrue(any(m["name"] == model for m in self.runtime.models()))
        self.assertEqual(self.runtime.generate({"model": model, "prompt": "test", "language": "en", "max_tokens": 64})["text"], "OK")
        self.manager.start({"action": "delete", "model": model})
        self.assertEqual(self.wait()["state"], "succeeded")

    def test_space_remote_and_test_generation_failure(self):
        with patch.object(self.manager, 'free_bytes', return_value=1):
            self.manager.start({'action': 'install', 'model': 'qwen3:0.6b'})
            self.assertEqual(self.wait()['error']['code'], 'disk_space')
        self.assertFalse(any(path == '/api/pull' for _, path, _, _ in self.provider.requests))
        for field in ['remote', 'bad_generation']:
            setattr(self.provider, field, True)
            self.manager.start({'action': 'verify', 'model': 'test:small'})
            self.assertEqual(self.wait()['state'], 'failed')
            setattr(self.provider, field, False)
        self.manager.start({'action': 'verify', 'model': 'test:small'})
        self.assertEqual(self.wait()['state'], 'succeeded')

    def test_validation_generation_exclusion_and_delete(self):
        for model in ['../test', 'https://evil.test/model', 'test:cloud', 'host.test/test:small', 'test:small']:
            with self.assertRaises(service.ApiError):
                self.manager.start({'action': 'install', 'model': model})
        self.assertEqual(self.provider.requests, [])
        self.manager.enter_generation()
        with self.assertRaises(service.ApiError):
            self.manager.start({'action': 'delete', 'model': 'test:small'})
        self.manager.leave_generation()
        self.manager.start({'action': 'delete', 'model': 'test:small'})
        self.assertEqual(self.wait()['state'], 'succeeded')
        self.assertEqual(self.runtime.models(), [])
        self.provider.models.append({"name": "qwen2.5:7b", "size": 15})
        self.manager.start({"action": "verify", "model": "qwen2.5:7b"})
        self.assertEqual(self.wait()["state"], "succeeded")


if __name__ == '__main__':
    unittest.main()
