import unittest
from pathlib import Path

from guardiao.explain import explain
from guardiao.policy import parse_rule
from guardiao.storage import load


LAB = Path(__file__).resolve().parents[1] / "examples" / "lab.yaml"
WEB = dict(src="192.0.2.10", dst="192.0.2.1", proto="tcp", dport=8080)
LAN = WEB | dict(proto="udp", dport=5353)


class ExplainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.rules = load(LAB)

    def test_five_lab_decisions(self):
        for packet, action, rule_id in (
            (WEB | dict(src="192.0.2.20"), "accept", "libera-admin"),
            (WEB, "drop", "bloqueia-web"),
            (WEB | dict(proto="icmp", dport=None), "drop", "bloqueia-ping"),
            (LAN | dict(iif="lan0", mac="02:00:00:00:00:10"), "drop", "bloqueia-lan"),
            (WEB | dict(src="2001:db8:1::10", dst="2001:db8:2::1", dport=8443),
             "drop", "bloqueia-v6"),
        ):
            with self.subTest(rule=rule_id):
                decision = explain(self.rules, **packet).splitlines()[-1]
                self.assertIn(f"{action} (regra {rule_id})", decision)

    def test_trace_stops_after_first_decision(self):
        trace = explain(self.rules, **WEB)
        self.assertIn("libera-admin — src 192.0.2.10 fora de 192.0.2.20/32", trace)
        self.assertNotIn("bloqueia-ping", trace)
        exception = explain(self.rules, **(WEB | dict(src="192.0.2.20")))
        self.assertNotIn("bloqueia-web", exception)

    def test_disabled_rule_and_default_policy(self):
        trace = explain(self.rules, **(LAN | dict(dport=53)))
        self.assertNotIn("dns-teste", trace)
        self.assertIn("dport 53 (esperado 5353)", trace)
        self.assertTrue(trace.endswith("accept (política padrão)"))

    def test_only_ask_for_missing_link_fields_if_they_affect_the_decision(self):
        for extra, field in (({}, "--iif e --mac"), ({"iif": "lan0"}, "--mac"),
                             ({"mac": "02:00:00:00:00:10"}, "--iif")):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, field + ".*bloqueia-lan"):
                explain(self.rules, **LAN, **extra)
        for extra in ({"iif": "lan1"}, {"mac": "02:00:00:00:00:11"}):
            self.assertIn("accept (política padrão)", explain(self.rules, **LAN, **extra))

    def test_destination_and_mac_are_checked_even_without_port_filters(self):
        rule = parse_rule(dict(id="local", action="drop", dst="2001:db8::/64",
                               iif="lan0", mac="02:00:00:00:00:aa"))
        packet = dict(src="2001:db8::1", dst="2001:db8::2", proto="icmpv6",
                      iif="lan0", mac="02:00:00:00:00:AA")
        self.assertIn("drop (regra local)", explain([rule], **packet))
        packet["dst"] = "2001:db8:1::2"
        self.assertIn("dst 2001:db8:1::2 fora de 2001:db8::/64", explain([rule], **packet))

    def test_invalid_packet_even_with_empty_policy(self):
        for changes in (
            dict(src="192.0.2.0/24"), dict(dst="192.0.2.1/32"), dict(src="invalid"),
            dict(dst="::1"), dict(src="fe80::1%eth0"), dict(proto="ftp"),
            dict(dport=None), dict(dport=65536), dict(dport=True), dict(proto="icmp"),
            dict(proto="icmpv6", dport=None), dict(proto="udp", dport=0),
            dict(mac="ff:ff:ff:ff:ff:ff"), dict(iif="bad iface"),
            dict(iif="lo", mac="02:00:00:00:00:10"),
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                explain([], **(WEB | changes))
