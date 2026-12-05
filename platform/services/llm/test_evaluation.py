"""Оценка не отправляет синтетический набор на внешний адрес."""
import unittest
from unittest.mock import patch
import service

DIGEST='a'*64
class EvaluationTests(unittest.TestCase):
    def body(self):
        return dict(model='test:small',prompt='Синтетический пример',language='kk',max_tokens=900,json_output=True,expected_digest=DIGEST)
    def test_external_runtime_is_rejected_before_any_request(self):
        for url in ['http://192.0.2.1:11434','https://example.invalid','']:
            runtime=service.Runtime(url)
            with patch.object(service,'request_json') as call:
                for embedding in [False,True]:
                    with self.assertRaises(service.ApiError) as error:runtime.evaluate(self.body(),embedding)
                    self.assertEqual(error.exception.code,'eval_local_only')
                call.assert_not_called()
        for url in ['http://localhost:11434','http://127.0.0.1:11434','http://[::1]:11434']:
            self.assertTrue(service.Runtime(url).evaluation_local())
    def test_generation_pins_digest_and_seed_without_forwarding_headers(self):
        runtime=service.Runtime('http://127.0.0.1:11434')
        calls=[]
        def request(url,body=None,**kwargs):
            calls.append((url,body,kwargs))
            if url.endswith('/api/tags'):return {'models':[{'name':'test:small','size':1,'digest':DIGEST}]}
            if url.endswith('/api/show'):return {'capabilities':['completion']}
            return {'response':'{}','done':True,'done_reason':'stop'}
        with patch.object(service,'request_json',side_effect=request):
            result=runtime.evaluate(self.body())
        self.assertEqual(result['model'],'test:small')
        generate=next(c for c in calls if c[0].endswith('/api/generate'))
        self.assertEqual(generate[1]['options'],{'seed':42,'temperature':.2,'num_predict':900,'num_thread':2,'num_ctx':8192})
        self.assertNotIn('expected_digest',generate[1]);self.assertNotIn('headers',generate[2])
    def test_digest_change_and_remote_model_are_rejected(self):
        runtime=service.Runtime('http://127.0.0.1:11434')
        with patch.object(runtime,'models',return_value=[dict(name='test:small',digest='b'*64)]),patch.object(service,'request_json') as request:
            with self.assertRaises(service.ApiError) as error:runtime.evaluate(self.body())
            self.assertEqual(error.exception.code,'eval_model_changed');request.assert_not_called()
        with patch.object(runtime,'models',return_value=[dict(name='test:small',digest=DIGEST)]),patch.object(service,'request_json',return_value={'remote_host':'remote.invalid','capabilities':['completion']}):
            with self.assertRaises(service.ApiError) as error:runtime.evaluate(self.body())
            self.assertEqual(error.exception.code,'eval_local_only')
        with patch.object(runtime,'models',side_effect=[[dict(name='test:small',digest=DIGEST)],[dict(name='test:small',digest='b'*64)]]),patch.object(runtime,'generate',return_value={'text':'{}'}),patch.object(service,'request_json',return_value={'capabilities':['completion']}):
            with self.assertRaises(service.ApiError) as error:runtime.evaluate(self.body())
            self.assertEqual(error.exception.code,'eval_model_changed')
    def test_public_generate_cannot_override_seed_or_expected_digest(self):
        with self.assertRaises(service.ApiError) as error:service.Runtime().generate(self.body())
        self.assertEqual(error.exception.code,'bad_request')

class EvaluationWorkerTests(unittest.TestCase):
    def test_worker_uses_evaluation_operation_and_keeps_token_private(self):
        import json
        from http.server import ThreadingHTTPServer
        from test_service import Provider,start
        class EvaluationProvider(Provider):
            def answer(self):
                if self.path!='/api/show':return super().answer()
                self.rfile.read(int(self.headers.get('Content-Length','0')))
                raw=json.dumps({'capabilities':['completion']}).encode();self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
        provider=ThreadingHTTPServer(('127.0.0.1',0),EvaluationProvider)
        provider.requests=[];provider.delay=0;provider.catalog={'models':[{'name':'test:small','size':1,'digest':DIGEST}]};provider.result={'response':'{}','done':True}
        runtime=service.Runtime(start(provider),timeout=2);server=service.Server(('127.0.0.1',0),'private-test-token',runtime);url=start(server)
        try:
            request=service.urllib.request.Request(url+'/api/v1/jobs/execute',json.dumps({'id':'eval-worker','operation':'evaluate','body':EvaluationTests().body()}).encode(),{'X-Service-Token':'private-test-token'})
            with service.HTTP.open(request,timeout=5) as response:self.assertTrue(json.load(response)['success'])
            generate=next(r for r in provider.requests if r[1]=='/api/generate');self.assertEqual(generate[3]['options']['seed'],42);self.assertNotIn('X-Service-Token',generate[2]);self.assertNotIn('Authorization',generate[2])
            request=service.urllib.request.Request(url+'/api/v1/evaluation/status')
            with self.assertRaises(service.urllib.error.HTTPError) as error:service.HTTP.open(request,timeout=3)
            self.assertEqual(error.exception.code,401);error.exception.close()
        finally:
            server.shutdown();server.server_close();provider.shutdown();provider.server_close()
