import io
import json
import unittest
from unittest.mock import patch

from guardiao import comparison, readings
from guardiao.explain import explain
from guardiao.policy import Rule


def match(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def snapshot(family, table, filters, packets):
    location = dict(family=family, table=table)
    chain = dict(location, name="forward", type="filter", hook="forward", prio=0, policy="accept")
    verdict = [{"counter": {"packets": packets, "bytes": packets * 84}}, {"accept": None}]
    rule = dict(location, chain="forward", comment="libera", expr=filters + verdict)
    return [{"chain": chain}, {"rule": rule}]


class ForwardReadingTests(unittest.TestCase):
    def setUp(self):
        self.filters = [match({"meta": {"key": "iifname"}}, "lan0"),
                        match({"meta": {"key": "oifname"}}, "lan1")]
        self.bridge = snapshot("bridge", "guardiao_bridge", self.filters, 2)
        self.routed = snapshot("inet", "guardiao_route", self.filters, 3)
        self.rule = Rule("libera", "accept", iif="lan0", oif="lan1")

    def test_compare_distinguishes_two_forward_chains_and_output_interface(self):
        self.routed[1]["rule"]["expr"][1] = match({"meta": {"key": "oifname"}}, "wan0")
        data = json.dumps({"nftables": self.bridge + self.routed})
        self.assertEqual(comparison.compare([self.rule], data, scope="bridge"), "")
        diff = comparison.compare([self.rule], data, scope="routed")
        self.assertIn('oifname "wan0"', diff)
        self.assertIn('oifname "lan1"', diff)
        with self.assertRaisesRegex(ValueError, "inet guardiao input ausente"):
            comparison.compare([self.rule], data)

    def test_bridge_icmp_checks_ethernet_type(self):
        for family, protocol, number in (("ip", "icmp", 1), (34525, "icmpv6", 58)):
            filters = self.filters + [match({"payload": {"protocol": "ether", "field": "type"}}, family),
                                      match({"meta": {"key": "l4proto"}}, number)]
            data = json.dumps({"nftables": snapshot("bridge", "guardiao_bridge", filters, 1)})
            rule = Rule("libera", "accept", iif="lan0", oif="lan1", proto=protocol)
            self.assertEqual(comparison.compare([rule], data, scope="bridge"), "")

    def test_live_reads_only_the_selected_chain(self):
        with patch.object(comparison.subprocess, "run") as run:
            run.return_value.returncode = 0
            comparison.read_live("routed")
            self.assertEqual(run.call_args.args[0],
                             ("nft", "-j", "list", "chain", "inet", "guardiao_route", "forward"))
            with self.assertRaises(ValueError):
                comparison.read_live("unknown")
            run.assert_called_once()

    def test_status_filters_same_rule_id_across_scopes(self):
        data = json.dumps({"nftables": self.bridge + self.routed})
        self.assertEqual(list(readings.counters(io.StringIO(data))), [])
        for scope, count in (("routed", 3), ("bridge", 2)):
            rows = list(readings.counters(io.StringIO(data), scope=scope))
            self.assertEqual(rows, [("libera", "accept", count, count * 84)])

    def test_journal_filters_old_and_scoped_prefixes(self):
        lines = [json.dumps({"MESSAGE": f"guardiao:{tag}bloqueia PROTO=TCP DPT={port}",
                             "__REALTIME_TIMESTAMP": "1767225600000000"})
                 for tag, port in (("", 80), ("routed:", 81), ("bridge:", 82), ("outro:", 83))]
        for scope, port in (("input", "80"), ("routed", "81"), ("bridge", "82")):
            event, = readings.events(lines, scope=scope)
            self.assertEqual(event[-3:], (port, "drop", "bloqueia"))

    def test_explain_requires_output_interface_only_for_possible_match(self):
        packet = dict(src="192.0.2.10", dst="192.0.2.20", proto="icmp")
        with self.assertRaisesRegex(ValueError, "--oif"):
            explain([self.rule], scope="bridge", iif="lan0", **packet)
        with self.assertRaisesRegex(ValueError, "--oif"):
            explain([], oif="lan1", **packet)
        for extra in ({"oif": "bad iface"}, {"oif": "lo"}, {"iif": "lo"}):
            with self.assertRaises(ValueError):
                explain([], scope="routed", **extra, **packet)
        self.assertIn("política padrão", explain([self.rule], scope="routed", iif="wan0", **packet))
        self.assertIn("política padrão", explain([self.rule], scope="routed", oif="wan0", **packet))
        trace = explain([self.rule], scope="bridge", iif="lan0", oif="lan1", **packet)
        self.assertIn("bridge guardiao_bridge forward", trace)
        self.assertIn("accept (regra libera)", trace)
