import json
import unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from test_service import start
import service

class Provider(BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply({'models':[{'name':'bge-m3:567m','size':100,'digest':self.server.digest}]})
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.server.requests.append((self.path,dict(self.headers),body))
        if self.path=='/api/show':return self.reply({'model_info':{},'capabilities':self.server.capabilities,**({'remote_host':'https://invalid.test'} if self.server.remote else {})})
        self.reply({'embeddings':self.server.vector})
    def reply(self,value):
        raw=json.dumps(value).encode();self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    def log_message(self,*args):pass

class EmbeddingTests(unittest.TestCase):
    def setUp(self):
        self.provider=ThreadingHTTPServer(('127.0.0.1',0),Provider);self.provider.digest='a'*64;self.provider.vector=[[2.0]+[0.0]*15];self.provider.capabilities=['embedding'];self.provider.remote=False;self.provider.requests=[]
        self.runtime=service.Runtime(start(self.provider),timeout=1);self.server=service.Server(('127.0.0.1',0),'test-token',self.runtime);self.url=start(self.server)
        self.body={'model':'bge-m3:567m','digest':'a'*64,'text':'Банк қызметкері болып қоңырау шалды.'}
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.provider.shutdown();self.provider.server_close()
    def call(self,path,body,token='test-token'):
        req=service.urllib.request.Request(self.url+path,json.dumps(body).encode(),{'X-Service-Token':token})
        try:
            with service.HTTP.open(req,timeout=3) as response:return response.status,json.load(response)
        except service.urllib.error.HTTPError as error:
            with error:return error.code,json.load(error)
    def test_vectors_contract_isolation_and_auth(self):
        status,result=self.call('/api/v1/jobs/execute',{'id':'embedding-test','operation':'embed','body':self.body});self.assertEqual(status,200,result);self.assertEqual(result['vector'],[1.0]+[0.0]*15)
        request=next(r for r in self.provider.requests if r[0]=='/api/embed');self.assertFalse(request[2]['truncate']);self.assertEqual(request[2]['input'],self.body['text']);self.assertNotIn('X-Service-Token',request[1]);self.assertNotIn('Authorization',request[1])
        for path,body in [('/api/v1/embed',self.body),('/api/v1/embedding/check',{'model':self.body['model']})]:self.assertEqual(self.call(path,body,token='')[0],401)
    def test_invalid_changed_cloud_and_non_embedding_models(self):
        for vector in [[],[[0.0]*16],[[1.0]*15],[[float('nan')]*16],[[True]*16],[[1.0]*2049]]:
            self.provider.vector=vector;self.assertEqual(self.call('/api/v1/embed',self.body)[0],502)
        self.provider.vector=[[1.0]*16];self.provider.digest='b'*64;self.assertEqual(self.call('/api/v1/embed',self.body)[0],409)
        self.provider.digest='a'*64;self.provider.capabilities=['completion'];self.assertEqual(self.call('/api/v1/embed',self.body)[0],400)
        self.provider.capabilities=['embedding'];self.provider.remote=True;self.assertEqual(self.call('/api/v1/embed',self.body)[0],400)
        self.assertEqual(self.call('/api/v1/embed',{**self.body,'text':'a'*10001})[0],400)
        self.assertEqual(self.call('/api/v1/embed',{**self.body,'url':'https://invalid.test'})[0],400)
    def test_manager_verifies_embedding_without_text_generation(self):
        checked=self.runtime.manager.check_model('bge-m3:567m');self.assertEqual(checked['digest'],'a'*64);self.assertTrue(any(r[0]=='/api/embed' for r in self.provider.requests));self.assertFalse(any(r[0]=='/api/generate' for r in self.provider.requests))
if __name__=='__main__':unittest.main()
