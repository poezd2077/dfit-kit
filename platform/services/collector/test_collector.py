import unittest

import collector as C

BRANDS = ["kaspi.kz", "halykbank.kz", "egov.kz"]
KW = ["kaspi", "halyk", "egov"]


class BrandMatching(unittest.TestCase):
    def test_lookalikes_match_and_own_domains_do_not(self):
        self.assertEqual(C.brand_match("kaspi-bonus.kz", KW, BRANDS), "kaspi")
        self.assertEqual(C.brand_match("pay.ka5pi-gold.com", KW, BRANDS), "kaspi", "цифра вместо буквы")
        self.assertEqual(C.brand_match("xn--hlyk-5ve.com", KW, BRANDS), None, "не похоже")
        self.assertEqual(C.brand_match("xn--kspi-53d.kz", KW, BRANDS), "kaspi", "кириллическая «а»")
        self.assertEqual(C.brand_match("h-a-l-y-k.top", KW, BRANDS), "halyk", "через дефисы")
        self.assertIsNone(C.brand_match("kaspi.kz", KW, BRANDS))
        self.assertIsNone(C.brand_match("shop.kaspi.kz", KW, BRANDS))
        self.assertIsNone(C.brand_match("example.com", KW, BRANDS))
        self.assertEqual(C.brand_match("mykaspi.top", KW, BRANDS), "kaspi", "слово в конце")
        self.assertEqual(C.brand_match("egovkz-portal.com", KW, BRANDS), "egov", "слово в начале")
        self.assertIsNone(C.brand_match("deljis.delaware.gov", KW, BRANDS), "не склеиваем части через точку")
        self.assertIsNone(C.brand_match("bosniaandherzegovina.ru", KW, BRANDS), "слово в середине чужого слова")
        self.assertIsNone(C.brand_match("jaskaspin.click", KW, BRANDS))

    def test_certificate_stream_dedupes(self):
        seen = set()
        got = C.ct_matches(["*.kaspi-pay.top", "kaspi-pay.top", "google.com", "id.egov.kz"], KW, BRANDS, seen)
        self.assertEqual([g["value"] for g in got], ["kaspi-pay.top"])
        self.assertEqual(C.ct_matches(["kaspi-pay.top"], KW, BRANDS, seen), [], "второй раз не отправляем")


class Feeds(unittest.TestCase):
    def test_brand_urls_always_kept_others_only_if_known(self):
        urls = C.parse_openphish("https://kaspi-login.xyz/a\nhttps://bank-of-nowhere.com/x\nftp://bad\n")
        items = C.feed_items("openphish", urls, KW, BRANDS)
        self.assertEqual([(i["value"], i["matched"], i["keep_if_known"]) for i in items], [
            ("https://kaspi-login.xyz/a", "kaspi", False),
            ("https://bank-of-nowhere.com/x", None, True),
        ])
        self.assertEqual(C.parse_urlhaus({"urls": [{"url": "http://a.test/x"}]}), ["http://a.test/x"])


class Twist(unittest.TestCase):
    def test_brand_owned_and_unresolved_lookalikes_are_dropped(self):
        rows = [
            {"fuzzer": "*original", "domain": "kaspi.kz", "dns_a": ["194.187.245.10"], "dns_ns": ["ns.bc.kz"]},
            {"fuzzer": "bitsquatting", "domain": "caspi.kz", "dns_a": ["194.187.245.10"], "dns_ns": ["ns.bc.kz"]},
            {"fuzzer": "addition", "domain": "kaspiy.kz", "dns_a": ["89.218.71.214"], "dns_ns": ["ns1.skilltex.kz"], "dns_mx": ["mx.kaspiy.kz"]},
            {"fuzzer": "bitsquatting", "domain": "kacpi.kz", "dns_a": ["!ServFail"], "dns_ns": ["!ServFail"]},
            {"fuzzer": "omission", "domain": "kapi.kz", "dns_a": ["185.98.5.220"]},
            {"fuzzer": "tld-swap", "domain": "kaspi.com.kz", "dns_a": ["1.2.3.4"]},
            {"fuzzer": "various", "domain": "kaspi-kz.com", "dns_a": ["1.2.3.5"]},
        ]
        got = C.twist_items("kaspi.kz", rows)
        self.assertEqual([g["value"] for g in got], ["kaspiy.kz", "kaspi.com.kz", "kaspi-kz.com"], "случайная опечатка kapi.kz отброшена")
        self.assertIn("есть почта", got[0]["context"])


PAGE = """
<div class="tgme_widget_message" data-post="police_kz/10"><div class="tgme_widget_message_text js-message_text" dir="auto">
Осторожно! Звонят с номера <b>8 (707) 123-45-67</b>, представляются банком.<br/>Сайт: kaspi-bonus.kz
</div></div>
<div class="tgme_widget_message" data-post="police_kz/11"><div class="tgme_widget_message_text js-message_text" dir="auto">
Фейковая ссылка <a href="https://halyk-pay.top/login">тут</a>, наш канал t.me/police_kz, звоните +7 777 000 11 22.
</div></div>
"""


class Telegram(unittest.TestCase):
    def test_posts_are_parsed_and_only_new_ones_returned(self):
        items, last = C.telegram_items("police_kz", PAGE)
        self.assertEqual(last, 11)
        got = [(i["type"], i["value"], i["url"]) for i in items]
        self.assertIn(("phone", "+77071234567", "https://t.me/police_kz/10"), got)
        self.assertIn(("domain", "kaspi-bonus.kz", "https://t.me/police_kz/10"), got)
        self.assertIn(("url", "https://halyk-pay.top/login", "https://t.me/police_kz/11"), got)
        self.assertIn(("phone", "+77770001122", "https://t.me/police_kz/11"), got)
        self.assertFalse(any("t.me" in v for _, v, _ in got if _ != "phone"), "ссылки на сам Telegram не берём")
        self.assertIn("Осторожно", items[0]["context"])
        items, _ = C.telegram_items("police_kz", PAGE, after=10)
        self.assertTrue(all(i["url"].endswith("/11") for i in items))

    def test_phones_of_other_countries(self):
        got = C.extract("Мошенник из Ташкента: +998 90 123-45-67, ещё +1 415 555 2671 и наш 8 707 123 45 67")
        phones = [v for k, v in got if k == "phone"]
        self.assertEqual(sorted(phones), ["+14155552671", "+77071234567", "+998901234567"])

    def test_channel_names(self):
        for raw in ("@police_kz", "https://t.me/s/police_kz", "t.me/police_kz/5", "police_kz"):
            self.assertEqual(C.channel_name(raw), "police_kz")
        self.assertIsNone(C.channel_name("https://evil.test/x"))
        self.assertIsNone(C.channel_name("a b"))


if __name__ == "__main__":
    unittest.main()
