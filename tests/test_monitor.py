import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from guardiao.monitor import parse_events, summarize

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def example(name):
    return (EXAMPLES / name).read_text(encoding="utf-8")


def journal(message, stamp="1767225600000000"):
    return json.dumps({"MESSAGE": message, "__REALTIME_TIMESTAMP": stamp})


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.raw = example("lab-chain.json")
        self.path = EXAMPLES / "lab.yaml"
        self.doc = json.loads(self.raw)
        self.chain = next(item["chain"] for item in self.doc["nftables"] if "chain" in item)
        self.rule = next(item["rule"] for item in self.doc["nftables"] if "rule" in item)

    def test_counts_verdicts_only_and_keeps_filters(self):
        with patch("subprocess.run") as run:
            data = summarize(self.raw, "input", self.path)
        run.assert_not_called()
        self.assertEqual(data["policy"], "accept")
        self.assertEqual(data["comparison"], "match")
        self.assertEqual(data["diff"], "")
        self.assertEqual(data["warning"], "")
        rules = data["rules"]
        self.assertEqual(len(rules), 5)
        self.assertEqual(rules[1], {
            "id": "bloqueia-web", "action": "drop", "packets": 2, "bytes": 120,
            "match": "ip saddr 192.0.2.0/24 tcp dport 8080",
        })
        self.assertIn("ether saddr 02:00:00:00:00:10", rules[3]["match"])
        self.assertIn("ip6 saddr 2001:db8:1::/64", rules[4]["match"])
        self.assertEqual(summarize(self.raw, "input")["comparison"], "none")

    def test_filters_are_live_when_yaml_differs(self):
        self.rule["expr"][1]["match"]["right"] = 9090
        result = summarize(json.dumps(self.doc), "input", self.path)
        self.assertEqual(result["comparison"], "different")
        self.assertIn("tcp dport 9090", result["rules"][0]["match"])
        self.assertRegex(result["diff"], r"(?m)^-.*9090")
        self.assertRegex(result["diff"], r"(?m)^\+.*8080")

    def test_three_scopes_in_one_capture_including_policy_drop(self):
        scopes = ("input", "routed", "bridge")
        objects = []
        for scope in scopes:
            objects.extend(json.loads(example(f"stateful-{scope}-chain.json"))["nftables"])
        for scope in scopes:
            with self.subTest(scope=scope):
                result = summarize(json.dumps({"nftables": objects}), scope,
                                   EXAMPLES / f"stateful-{scope}.yaml")
                self.assertEqual(result["comparison"], "match")
                self.assertEqual(result["warning"], "")
                self.assertEqual(result["policy"], "drop")
                self.assertEqual(result["rules"][-1]["id"], "policy-drop")
                self.assertTrue(result["rules"][-1]["match"])
                self.assertTrue(any("ct state" in row["match"] for row in result["rules"]))

    def test_failed_comparison_keeps_metrics_without_disclosing_paths_or_yaml(self):
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "private.yaml"
            bad.write_text("private-key: [", encoding="utf-8")
            for path in (bad, bad.with_name("missing.yaml"), EXAMPLES / "bridge.yaml"):
                with self.subTest(path=path):
                    result = summarize(self.raw, "input", path)
                    self.assertEqual(result["comparison"], "error")
                    self.assertTrue(result["warning"])
                    self.assertNotIn("private", result["warning"])
                    self.assertNotIn(folder, result["warning"])
                    self.assertEqual(result["diff"], "")
                    self.assertEqual(result["rules"], summarize(self.raw, "input")["rules"])

    def test_unknown_filter_is_visible_and_unidentified_rule_not_counted(self):
        self.rule["expr"][0] = {"unknown": 1}
        self.doc["nftables"].append({"rule": self.rule | {"comment": "fora do padrão"}})
        result = summarize(json.dumps(self.doc), "input", self.path)
        self.assertEqual(result["comparison"], "error")
        self.assertIn("desconhecida", result["warning"])
        self.assertIn("desconhecida", result["rules"][0]["match"])
        self.assertEqual(len(result["rules"]), 5)

    def test_empty_chain_is_distinct_from_missing_chain(self):
        raw = json.dumps({"nftables": [{"chain": self.chain}]})
        self.assertEqual(summarize(raw, "input")["rules"], [])
        with self.assertRaisesRegex(ValueError, "guardiao_route forward ausente"):
            summarize(raw, "routed")
        with self.assertRaisesRegex(ValueError, "scope"):
            summarize(raw, "invalid")

    def test_invalid_or_ambiguous_capture(self):
        for raw in ("", "[", "{}", '{"nftables":[null]}', '{"nftables":[],"nftables":[]}',
                    '{"nftables":[{"chain":{}}]}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                summarize(raw, "input")
        for obj in ({"chain": self.chain}, {"rule": self.rule}, {"rule": self.rule | {"expr": []}}):
            with self.subTest(obj=obj), self.assertRaises(ValueError):
                summarize(json.dumps({"nftables": self.doc["nftables"] + [obj]}), "input")
        self.chain["policy"] = "reject"
        with self.assertRaisesRegex(ValueError, "cabeçalho"):
            summarize(json.dumps(self.doc), "input")

    def test_rejects_missing_negative_or_non_integer_counter(self):
        for value in (None, {}, {"packets": 1}, {"packets": -1, "bytes": 1},
                      {"packets": True, "bytes": 0}, {"packets": 0, "bytes": "1"}):
            self.rule["expr"][-2] = {"counter": value}
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "contador"):
                summarize(json.dumps(self.doc), "input")
        del self.rule["expr"][-2]
        with self.assertRaisesRegex(ValueError, "contador"):
            summarize(json.dumps(self.doc), "input")


class JournalTests(unittest.TestCase):
    def test_latest_first_and_utc(self):
        events, invalid = parse_events(example("events.jsonl"), "input")
        self.assertEqual(invalid, 0)
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0], {
            "time": "2026-01-01T00:00:02+00:00", "src": "2001:db8:1::20",
            "dst": "2001:db8:2::1", "proto": "TCP", "port": "8443",
            "action": "drop", "id": "bloqueia-v6",
        })
        self.assertEqual(events[1]["port"], "-")

    def test_scope_isolation_and_missing_network_fields(self):
        lines = [journal(f"guardiao:{tag}regra IN=lan0 PROTO={proto}")
                 for tag, proto in (("", "UDP"), ("routed:", "TCP"), ("bridge:", "ARP"))]
        for scope, proto in (("input", "UDP"), ("routed", "TCP"), ("bridge", "ARP")):
            events, invalid = parse_events("\n".join(lines), scope)
            self.assertEqual(invalid, 0)
            event, = events
            self.assertEqual(event["proto"], proto)
            self.assertEqual(event["src"], "-")
            self.assertEqual(event["dst"], "-")
        self.assertEqual(parse_events("", "input"), ([], 0))
        with self.assertRaisesRegex(ValueError, "scope"):
            parse_events("", "other")

    def test_bad_rows_counted_unrelated_rows_ignored_and_addresses_normalized(self):
        bad = ["{", "null", "{}", '{"MESSAGE":"guardiao:web PROTO=UDP"}',
               journal("guardiao:web PROTO=TCP", "x"), journal("guardiao:web SRC=999.0.0.1"),
               journal("guardiao:web SRC=192.0.2.1/24"), journal("guardiao:web SRC=1.2.3.4 SRC=1.2.3.5")]
        other = ["", journal("kernel: message"), journal("guardiao:routed:web SRC=invalid")]
        logged = journal("guardiao:web SRC=2001:0DB8::01 PROTO=ICMP [SRC=192.0.2.9 DPT=99]")
        events, invalid = parse_events("\n".join(bad + other + [logged]), "input")
        self.assertEqual(invalid, len(bad))
        event, = events
        self.assertEqual(event["src"], "2001:db8::1")
        self.assertEqual(event["port"], "-")

    def test_keeps_latest_500_by_microseconds_even_in_reverse_order(self):
        lines = [journal(f"guardiao:web PROTO=TCP DPT={i}", str(1767225600000000 + i))
                 for i in range(505, 0, -1)]
        events, invalid = parse_events("\n".join(lines), "input")
        self.assertEqual(invalid, 0)
        self.assertEqual([row["port"] for row in events], [str(i) for i in range(505, 5, -1)])
