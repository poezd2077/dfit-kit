"""Тесты OSINT Service: офлайн-анализ и поиск упоминаний через поддельный SearXNG на этом компьютере."""
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import service


class FakeWeb(BaseHTTPRequestHandler):
    """Поддельный SearXNG и сайт: поисковик возвращает одну ссылку, на странице есть номер."""
    pages = {}

    def do_GET(self):
        if self.path.startswith("/search"):
            body = json.dumps({"results": [{
                "url": "http://%s/ads/1" % self.headers["Host"], "title": "Объявление",
                "content": "Звоните 8 701 234 56 78, предоплата", "engine": "fake"}]}).encode()
            kind = "application/json"
        elif self.path == "/robots.txt":
            body, kind = b"User-agent: *\nAllow: /\n", "text/plain"
        else:
            body = "<html><body>Квартира посуточно. Звоните +7 (701) 234-56-78</body></html>".encode()
            kind = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ServiceTest(unittest.TestCase):
    def setUp(self):
        for k in [k for k in os.environ if k.startswith("OSINT_")]:
            del os.environ[k]

    def test_offline_analysis_of_a_kazakh_number(self):
        r = service.handle_analyze({"phone": "+77012345678"})
        facts = {f["attribute"]: f["value"] for f in r["findings"]}
        self.assertEqual(facts["phone.valid"], True)
        self.assertEqual(facts["phone.region"]["code"], "KZ")
        self.assertEqual(facts["phone.number_type"], "мобильный")
        self.assertIn("phone.allocated_carrier", facts)
        self.assertEqual(r["ran"], ["phone.numbering"])
        self.assertTrue(all(f["confidence"] == "confirmed" for f in r["findings"]))

    def test_mentions_without_provider_are_skipped(self):
        ok, why = service.mentions_available()
        self.assertFalse(ok)
        self.assertIn("OSINT_SEARXNG_URL", why)
        r = service.handle_mentions({"phone": "+77012345678"})
        self.assertEqual((r["ran"], r["findings"]), ([], []))
        self.assertEqual({s["module"] for s in r["skipped"]}, {"mentions.phone", "mentions.telegram"})

    def test_mentions_through_a_search_provider(self):
        web = ThreadingHTTPServer(("127.0.0.1", 0), FakeWeb)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        try:
            os.environ["OSINT_SEARXNG_URL"] = "http://127.0.0.1:%d" % web.server_port
            os.environ["OSINT_SEARXNG_MIN_INTERVAL"] = "0"
            os.environ["OSINT_TG_DISCOVERY_QUERIES"] = "0"
            self.assertTrue(service.mentions_available()[0])
            r = service.handle_mentions({"phone": "+77012345678"})
            self.assertIn("mentions.phone", r["ran"])
            mentions = [f for f in r["findings"] if f["attribute"].startswith("mention.")]
            self.assertTrue(mentions, r)
            self.assertTrue(any("/ads/1" in json.dumps(f["value"], ensure_ascii=False) + f["url"] for f in mentions), mentions)
        finally:
            web.shutdown()


if __name__ == "__main__":
    unittest.main()
