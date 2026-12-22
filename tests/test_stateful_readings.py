import json
import unittest

from guardiao import comparison, recovery
from guardiao.explain import explain
from guardiao.policy import Rule


def capture(*filters, scope="input", default="accept"):
    family, table, hook = recovery.target(scope)
    target = dict(family=family, table=table)
    chain = dict(target, name=hook, type="filter", hook=hook, prio=0, policy=default)
    target["chain"] = hook
    expressions = [{"match": dict(op=op, left=left, right=right)} for op, left, right in filters]
    counter = {"counter": {"packets": 2, "bytes": 104}}
    rules = [{"chain": chain}, {"rule": dict(target, comment="teste", expr=[
        *expressions, counter, {"accept": None},
    ])}]
    if default == "drop":
        rules += [
            {"rule": dict(target, expr=[
                {"limit": dict(rate=5, per="second", burst=10)},
                {"log": {"prefix": "guardiao:policy-drop "}},
            ])},
            {"rule": dict(target, comment="policy-drop", expr=[counter, {"drop": None}])},
        ]
    return json.dumps({"nftables": rules})


CT = {"ct": {"key": "state"}}
TYPE = {"payload": {"protocol": "icmpv6", "field": "type"}}
TCP = dict(src="192.0.2.10", dst="192.0.2.1", proto="tcp", dport=8080)
ND = dict(src="fe80::1", dst="ff02::1:ff00:2", proto="icmpv6")


class StatefulCompareTests(unittest.TestCase):
    def test_state_names_and_single_numeric_flags(self):
        for state, bit in (("invalid", 1), ("established", 2), ("related", 4),
                           ("new", 8), ("untracked", 64)):
            rule = Rule("teste", "accept", state=state)
            for right in (bit, state):
                data = capture(("in", CT, right))
                self.assertEqual(comparison.compare([rule], data), "")

    def test_unknown_state_and_unsupported_operations_are_inconclusive(self):
        for op, value in (("in", 6), ("in", True), ("in", "old"), ("in", ["new", "related"]),
                          ("!=", "established")):
            with self.assertRaisesRegex(ValueError, "inconclusiva"):
                comparison.compare([], capture((op, CT, value)))

    def test_state_and_default_policy_differences_are_visible(self):
        data = capture(("in", CT, "established"), default="drop")
        active = Rule("teste", "accept", state="established")
        self.assertEqual(comparison.compare([active], data, default="drop"), "")
        self.assertIn("policy drop", comparison.compare([active], data))
        changed = Rule("teste", "accept", state="new")
        diff = comparison.compare([changed], data, default="drop")
        self.assertIn("-ct state established", diff)
        self.assertIn("+ct state new", diff)

    def test_icmpv6_numbers_symbolic_names_and_bridge_arp(self):
        for number, name in ((2, "packet-too-big"), (135, "nd-neighbor-solicit"),
                             (136, "nd-neighbor-advert")):
            rule = Rule("teste", "accept", proto="icmpv6", icmpv6_type=number)
            for value in (name, number):
                self.assertEqual(comparison.compare([rule], capture(("==", TYPE, value))), "")
        arp = Rule("teste", "accept", ether_type="arp")
        for value in (2054, "arp"):
            ether = {"payload": {"protocol": "ether", "field": "type"}}
            data = capture(("==", ether, value), scope="bridge")
            self.assertEqual(comparison.compare([arp], data, scope="bridge"), "")


class StatefulExplainTests(unittest.TestCase):
    def test_explicit_state_and_default(self):
        rules = [Rule("retorno", "accept", state="established")]
        self.assertIn("accept (regra retorno)", explain(rules, **TCP, state="established", default="drop"))
        decision = explain(rules, **TCP, state="new", default="drop")
        self.assertIn("drop (política padrão", decision)
        self.assertIn("policy-drop", decision)

    def test_missing_state_or_icmpv6_type_only_matters_if_other_fields_match(self):
        rules = [Rule("vizinho", "accept", state="new", proto="icmpv6", icmpv6_type=135)]
        with self.assertRaisesRegex(ValueError, "--state.*--icmpv6-type"):
            explain(rules, **ND)
        with self.assertRaisesRegex(ValueError, "--icmpv6-type"):
            explain(rules, **ND, state="new")
        self.assertIn("regra vizinho", explain(rules, **ND, state="new", icmpv6_type=135))
        self.assertIn("política padrão", explain(rules, **ND, icmpv6_type=136))
        self.assertIn("política padrão", explain(rules, **TCP))

    def test_an_arp_exception_never_accepts_an_ip_packet(self):
        arp = Rule("resolve", "accept", ether_type="arp", iif="lan0")
        trace = explain([arp], **TCP, scope="bridge", default="drop")
        self.assertIn("ARP", trace)
        self.assertIn("drop (política padrão", trace)

    def test_bad_state_and_icmpv6_type_even_if_policy_is_empty(self):
        for args in (TCP | {"state": "unknown"}, TCP | {"icmpv6_type": 135},
                     ND | {"icmpv6_type": True}, ND | {"icmpv6_type": 256},
                     TCP | {"default": "reject"}):
            with self.assertRaises(ValueError):
                explain([], **args)
