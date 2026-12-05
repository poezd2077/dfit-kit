import unittest

import analysis as a
import enrich


class ExtractTest(unittest.TestCase):
    def kinds(self, text):
        return [(i["type"], i["value"]) for i in a.extract(text)]

    def test_complaint_text(self):
        text = ("Позвонили с номера 8 (777) 123-45-67, представились службой безопасности банка. "
                "Просили код из СМС и перевести деньги на карту 4276 1600 0000 0001. "
                "Прислали ссылку https://secure-bank.test/app?id=5. Писал @bank_support_kz, почта Help@Secure-Bank.test. "
                "Ещё упоминали сайт bank-help.kz и номер +7 701 555 00 11.")
        self.assertEqual(self.kinds(text), [
            ("url", "https://secure-bank.test/app?id=5"),
            ("email", "help@secure-bank.test"),
            ("card", "4276160000000001"),
            ("phone", "+77771234567"),
            ("phone", "+77015550011"),
            ("username", "@bank_support_kz"),
            ("domain", "bank-help.kz"),
        ])

    def test_card_keeps_full_value_for_exact_matching(self):
        found = a.extract("карта 4276160000000001")
        self.assertEqual([i["value"] for i in found], ["4276160000000001"])
        self.assertEqual(found[0]["type"], "card")

    def test_random_16_digits_are_not_a_card(self):
        self.assertEqual(self.kinds("заказ 1234567812345678"), [])

    def test_no_duplicates_and_no_false_domains(self):
        self.assertEqual(self.kinds("example.kz, Example.KZ и снова example.kz"), [("domain", "example.kz")])
        # Домен из ссылки и почты отдельным сайтом не считается; файл.расширение — не домен.
        self.assertEqual(self.kinds("см. https://a.test/x и b@c.test, файл отчёт.docx"),
                         [("url", "https://a.test/x"), ("email", "b@c.test")])
        self.assertEqual(self.kinds("Обычный текст без признаков. Цена 8 500 тенге."), [])

    def test_phones_of_other_countries(self):
        got = self.kinds("звонили с +998 90 123-45-67 и +1 (415) 555-2671, карта не номер")
        self.assertEqual(got, [("phone", "+998901234567"), ("phone", "+14155552671")])
        self.assertEqual(self.kinds("цена +12 тенге"), [])

    def test_phone_formats(self):
        for raw in ["+7 777 123 45 67", "87771234567", "8-777-123-45-67", "7 (777) 1234567"]:
            self.assertEqual(self.kinds("тел " + raw), [("phone", "+77771234567")], raw)
    def test_payment_accounts_are_typed_and_not_treated_as_phones(self):
        text = 'Карта 3782 822463 10005; IBAN kz86 125k zt50 0410 0100; TRON TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL; ETH 0x5AEDA56215b167893e80B4fE645BA6d5Bab767DE'
        found = self.kinds(text)
        self.assertIn(('card', '378282246310005'), found)
        self.assertIn(('iban', 'KZ86125KZT5004100100'), found)
        self.assertIn(('tron', 'TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL'), found)
        self.assertIn(('ethereum', '0x5AEDA56215b167893e80B4fE645BA6d5Bab767DE'), found)
        self.assertFalse(any(kind == 'phone' for kind, _ in found))
        self.assertEqual(self.kinds('карта 0000000000000000'), [])
        self.assertEqual(self.kinds('счёт KZ86125KZT5004100101'), [])



class MarkersTest(unittest.TestCase):
    def test_markers(self):
        got = a.markers("Сотрудник банка сказал срочно назвать код из СМС и никому не говорить.")
        self.assertEqual(got, ["просят код из СМС", "представляются банком или службой безопасности", "торопят",
                               "просят никому не рассказывать"])
        self.assertEqual(a.markers("Купил телефон в магазине, всё хорошо."), [])


class ScoreTest(unittest.TestCase):
    def test_plain_case_is_low(self):
        r = a.score({"title": "Вопрос", "description": "Позвонили и положили трубку", "indicators": [{"type": "phone", "value": "+77001112233"}]})
        self.assertEqual((r["score"], r["level"]), (0, "low"))

    def test_scam_with_young_lookalike_domain_is_high(self):
        r = a.score({
            "title": "Звонок из банка",
            "description": "Служба безопасности просила код из СМС, срочно.",
            "indicators": [{"type": "url", "value": "https://secure-bank-12.test/login"}],
            "enrichments": {"secure-bank-12.test": {"age_days": 6}},
            "matches": [{"confidence": 1.0}] * 4,
            "network_size": 40,
        })
        self.assertEqual(r["level"], "high")
        self.assertEqual(r["score"], 100)
        text = " ".join(x["text"] for x in r["reasons"])
        for part in ["приёмы мошенников", "похож на подделку", "моложе месяца", "ещё в 4 инцидентах", "сеть из 40"]:
            self.assertIn(part, text)

    def test_reasons_add_up_to_score(self):
        r = a.score({"title": "x", "description": "нужна предоплата", "indicators": [{"type": "domain", "value": "examp1e.kz"}],
                     "matches": [{"confidence": 0.8}]})
        self.assertEqual(r["score"], sum(x["points"] for x in r["reasons"]))
        self.assertEqual(r["level"], "medium")

    def test_lookalike_rules(self):
        self.assertTrue(a.looks_like_fake("examp1e.kz"))
        self.assertTrue(a.looks_like_fake("secure-bank.test"))
        self.assertTrue(a.looks_like_fake("192.168.1.10"))
        self.assertIsNone(a.looks_like_fake("example.kz"))
        self.assertIsNone(a.looks_like_fake("shop24.kz"))


class SummaryTest(unittest.TestCase):
    def test_summary(self):
        s = a.summarize({"title": "Ссылка на оплату", "incidents": 12, "open": 9, "bridges_to": [4],
                         "indicators": [{"type": "domain", "value": "pay-courier.test", "degree": 7},
                                        {"type": "domain", "value": "pay-c0urier.test", "degree": 4},
                                        {"type": "phone", "value": "+77001112233", "degree": 1}]})
        for part in ["Сеть из 12 инцидентов", "открыто 9", "домен pay-courier.test (в 7 инцидентах)",
                     "Сайтов в сети: 2", "сетями #4", "не доказательство"]:
            self.assertIn(part, s)


class RdapTest(unittest.TestCase):
    SAMPLE = {
        "ldhName": "EXAMPLE.COM",
        "status": ["client delete prohibited"],
        "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"}],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                         ["fn", {}, "text", "Example Registrar, Inc."]]]}],
    }

    def test_parse(self):
        r = enrich.parse_rdap(self.SAMPLE, today="2026-11-17")
        self.assertEqual(r["registered"], "1995-08-14")
        self.assertEqual(r["expires"], "2027-08-13")
        self.assertEqual(r["age_days"], 11418)
        self.assertEqual(r["registrar"], "Example Registrar, Inc.")
        self.assertEqual(r["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"])

    def test_parse_empty(self):
        r = enrich.parse_rdap({}, today="2026-11-17")
        self.assertEqual((r["registered"], r["age_days"], r["nameservers"]), (None, None, []))

    def test_only_real_looking_domains_are_looked_up(self):
        for ok in ["example.com", "sub.Example.KZ", "xn--80ak6aa92e.com"]:
            self.assertTrue(enrich.valid_domain(ok), ok)
        for bad in ["localhost", "10.0.0.1", "a b.com", "http://x.com", "x.com/path", "", "-bad.com", "evil.com\n"]:
            self.assertFalse(enrich.valid_domain(bad), repr(bad))


if __name__ == "__main__":
    unittest.main()
