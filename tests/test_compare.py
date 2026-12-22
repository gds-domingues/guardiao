import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from guardiao.cli import main
from guardiao.comparison import compare
from guardiao.policy import parse_rule

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CHAIN = EXAMPLES / "lab-chain.json"


class CompareTests(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads(CHAIN.read_text(encoding="utf-8"))
        self.items = self.doc["nftables"]
        self.chain = next(item["chain"] for item in self.items if "chain" in item)
        self.rules = [item["rule"] for item in self.items if "rule" in item]

    def compare(self, expected, *, raw=None, file=None):
        args = ["compare", str(EXAMPLES / "lab.yaml")]
        if file:
            args.append(str(file))
        stream = io.StringIO(json.dumps(self.doc) if raw is None else raw)
        output = io.StringIO()
        with patch("sys.stdin", stream), redirect_stdout(output), redirect_stderr(output):
            code = main(args)
        self.assertEqual(code, expected, output.getvalue())
        return output.getvalue()

    def test_real_capture_from_file(self):
        self.compare(0, file=CHAIN, raw="")

    def test_traffic_and_handles_do_not_change_policy(self):
        self.chain["handle"] += 10
        for rule in self.rules:
            rule["handle"] += 10
            for expr in rule["expr"]:
                if "counter" in expr:
                    expr["counter"].update(packets=50000, bytes=3000000)
        self.compare(0)

    def test_kernel_protocol_spelling_and_implicit_icmp_family(self):
        for proto, value in (("icmpv6", "ipv6-icmp"), ("icmpv6", 58), ("icmp", 1), ("udp", 17)):
            with self.subTest(proto=proto, value=value):
                planned = parse_rule({"id": "teste", "proto": proto, "action": "accept"})
                rule = dict(self.rules[0], comment="teste", expr=[
                    {"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": value}},
                    {"counter": {"packets": 1, "bytes": 84}}, {"accept": None},
                ])
                data = json.dumps({"nftables": [{"chain": self.chain}, {"rule": rule}]})
                self.assertEqual(compare([planned], data), "")

    def test_unrelated_chain_is_ignored_but_unscoped_rule_is_an_error(self):
        unrelated = self.rules[0] | {"chain": "forward", "expr": [{"queue": {"num": 42}}]}
        self.items.append({"rule": unrelated})
        self.compare(0)
        del unrelated["chain"]
        self.compare(2)

    def test_diff_shows_active_port_removed_and_planned_port_added(self):
        self.rules[0]["expr"][1]["match"]["right"] = 9090
        diff = self.compare(1)
        self.assertRegex(diff, r"(?m)^-.*9090")
        self.assertRegex(diff, r"(?m)^\+.*8080")

    def test_policy_comment_verdict_and_log_are_significant(self):
        for target, key, value in (
            (self.chain, "policy", "drop"),
            (self.rules[0], "comment", "outra-regra"),
            (self.rules[0]["expr"], -1, {"drop": None}),
            (self.rules[1]["expr"][-1]["log"], "prefix", "outro "),
            (self.rules[1]["expr"][-2]["limit"], "rate", 25),
        ):
            with self.subTest(change=key):
                original = target[key]
                target[key] = value
                try:
                    self.assertIn("@@", self.compare(1))
                finally:
                    target[key] = original

    def test_moving_exception_after_drop_changes_policy(self):
        first = next(i for i, item in enumerate(self.items) if "rule" in item)
        self.items.append(self.items.pop(first))
        self.assertIn("libera-admin", self.compare(1))

    def test_unsupported_expression_is_named(self):
        self.rules[0]["expr"][-1] = {"queue": {"num": 42}}
        self.assertIn("queue", self.compare(2))

    def test_malformed_input_and_missing_target_chain(self):
        duplicate = '{"nftables": [], "nftables": ' + json.dumps(self.items) + "}"
        for raw in ("{", "[]", '{"nftables": []}', duplicate):
            with self.subTest(raw=raw):
                self.assertTrue(self.compare(2, raw=raw).strip())
        self.chain["name"] = "forward"
        self.compare(2)
