"""Открытые источники — только локальные HTTP-ответы, интернет в тестах запрещён."""
import asyncio
import json
import logging
import unittest
from unittest.mock import patch
import httpx
import service
from public_sources import PublicSourcesModule
from osint_toolkit.core.detector import parse_as
from osint_toolkit.core.models import TargetType
from osint_toolkit.modules.base import ModuleContext
from osint_toolkit.net.services import NetworkServices

class PublicSourcesTest(unittest.TestCase):
    def run_target(self,kind,value,respond,network=True):
        requests=[]
        def handler(req):
            requests.append(req)
            return respond(req)
        module=PublicSourcesModule()
        module.client_factory=lambda **kw:httpx.AsyncClient(transport=httpx.MockTransport(handler),**kw)
        settings=service.settings()
        ctx=ModuleContext(settings=settings,logger=logging.getLogger('test'),**({'net':NetworkServices(settings)} if network else {}))
        result=asyncio.run(module.run(parse_as(value,kind,default_region='KZ'),ctx))
        return result,requests
    def test_domain_uses_public_api_without_contacting_target(self):
        def respond(req):
            if req.url.host=='dns.google':return httpx.Response(200,json={'Status':0,'Answer':[{'type':1,'data':'192.0.2.1'}]})
            return httpx.Response(200,json={'archived_snapshots':{'closest':{'available':True,'timestamp':'20200101','url':'https://web.archive.org/web/20200101/https://example.org/'}}})
        out,requests=self.run_target(TargetType.DOMAIN,'example.org',respond)
        self.assertEqual(len(out.findings),2)
        self.assertEqual({r.url.host for r in requests},{'dns.google','archive.org'})
        self.assertTrue(all(r.headers['user-agent']=='tip-osint/0.1' for r in requests))
    def test_username_and_name_are_unverified_public_matches(self):
        out,req=self.run_target(TargetType.USERNAME,'octocat',lambda r:httpx.Response(200,json={'login':'octocat','bio':'Public profile','public_repos':8}))
        self.assertEqual(len(out.findings),1);self.assertEqual(out.findings[0].confidence.value,'unverified')
        out,_=self.run_target(TargetType.NAME,'Иван Иванов',lambda r:httpx.Response(200,json={'query':{'search':[{'pageid':42,'title':'Иван Иванов','snippet':'<b>Иван</b> Иванов'}]}}))
        self.assertEqual(len(out.findings),1);self.assertEqual(out.findings[0].source_url,'https://ru.wikipedia.org/?curid=42')
    def test_offline_blocked_and_oversized_responses_do_not_become_findings(self):
        out,requests=self.run_target(TargetType.EMAIL,'test@example.org',lambda r:httpx.Response(429,json={}))
        self.assertFalse(out.findings);self.assertTrue(out.errors)
        out,requests=self.run_target(TargetType.EMAIL,'test@example.org',lambda r:httpx.Response(200,json={}),False)
        self.assertFalse(requests)
        out,_=self.run_target(TargetType.EMAIL,'test@example.org',lambda r:httpx.Response(200,content=b'x'*(256*1024+1)))
        self.assertFalse(out.findings);self.assertTrue(out.errors)
    def test_service_caps_override_expensive_defaults(self):
        with patch.dict('os.environ',{'OSINT_SEARCH_MAX_QUERIES':'200','OSINT_VERIFY_PAGES':'300','OSINT_HTTP_CONCURRENCY':'32'}):
            s=service.settings();self.assertEqual(s.search_max_queries,4);self.assertEqual(s.verify_pages,2);self.assertEqual(s.http_concurrency,2);self.assertEqual(s.verify_documents,0)
    def test_diagnostics_rejects_targets(self):
        with self.assertRaises(ValueError):service.handle_diagnostics({'value':'example.org'})

class SearchCoverageTest(unittest.TestCase):
    def test_search_parameters_are_not_counted_as_found_information(self):
        from osint_toolkit.modules.base import BaseModule, ModuleOutput
        from osint_toolkit.core.models import Confidence
        class Scope(BaseModule):
            name='scope.test'
            target_types=frozenset({TargetType.PHONE})
            async def run(self,target,ctx):
                return ModuleOutput(findings=[self.finding(target,'mention.phone_search_scope',{'queries_planned':4,'queries_with_results':0},Confidence.CONFIRMED,'test','https://example.org/','Параметры поиска')])
        result=asyncio.run(service.run_modules('+77012345678',[Scope()],network=False))
        self.assertEqual(result['findings'],[])
        self.assertEqual(len(result['coverage']),1)
