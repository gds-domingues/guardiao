import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from guardiao.cli import main
from guardiao.readings import counters, events

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "lab.yaml"
        self.path.write_bytes((EXAMPLES / "base.yaml").read_bytes())

    def run_cli(self, command, *args, code=0):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = main([command, str(self.path), *args])
        self.assertEqual(result, code, output.getvalue())
        return output.getvalue()

    def test_lifecycle_and_diff(self):
        self.run_cli("add", "web", "drop", "--src", "192.0.2.0/24", "--proto", "tcp", "--dport", "80")
        saved = self.path.read_bytes()
        plan = self.run_cli("plan")
        self.assertIn("tcp dport 80", plan)
        self.assertIn("+add rule", self.run_cli("plan", "--against", str(EXAMPLES / "base.yaml")))
        self.assertEqual(self.path.read_bytes(), saved)
        self.run_cli("disable", "web")
        self.assertIn("off\tweb", self.run_cli("list"))
        self.assertNotIn("web", self.run_cli("plan"))
        self.run_cli("enable", "web")
        self.assertEqual(plan, self.run_cli("plan"))
        self.run_cli("remove", "web")
        self.assertEqual("", self.run_cli("plan", "--against", str(EXAMPLES / "base.yaml")))

    def test_rejected_edit_preserves_file(self):
        self.run_cli("add", "rede", "drop", "--src", "192.0.2.0/24")
        saved = self.path.read_bytes()
        self.run_cli("add", "host", "accept", "--src", "192.0.2.10", code=2)
        self.run_cli("remove", "inexistente", code=2)
        self.assertEqual(self.path.read_bytes(), saved)

    def test_ambiguous_yaml(self):
        for fields in ("dport: 010", "dport: 22, dport: 80", "enabled: yes", "dport: !bad 80"):
            self.path.write_text("version: 1\nrules:\n- {id: web, action: drop, proto: tcp, "
                                 + fields + "}\n", encoding="utf-8")
            self.run_cli("validate", code=2)

    def test_lab_plan(self):
        self.path.write_bytes((EXAMPLES / "lab.yaml").read_bytes())
        plan = self.run_cli("plan")
        self.assertNotIn("dns-teste", plan)
        self.assertIn('iifname "lan0" ether saddr 02:00:00:00:00:10 udp dport 5353', plan)
        self.assertEqual(plan.count("counter "), 5)


class ReadingTests(unittest.TestCase):
    def test_only_own_chain_and_no_double_count(self):
        doc = json.loads((EXAMPLES / "chain.json").read_text())
        rule = doc["nftables"][1]["rule"]
        doc["nftables"].extend([{"rule": rule | {"table": "outra"}},
                                {"rule": rule | {"expr": [{"log": {}}]}}])
        self.assertEqual(list(counters(io.StringIO(json.dumps(doc)))),
                         [("bloqueia-ping", "drop", 3, 252)])

    def test_unrelated_log_and_icmp_without_port(self):
        stream = io.StringIO('{"MESSAGE":"outro evento"}\n' + (EXAMPLES / "events.jsonl").read_text())
        udp, icmp, ipv6 = list(events(stream))
        self.assertEqual(udp, ("2026-01-01T00:00:00+00:00", "192.0.2.10", "192.0.2.1",
                               "UDP", "5353", "drop", "bloqueia-lan"))
        self.assertEqual(icmp[4], "-")
        self.assertEqual(ipv6[1], "2001:db8:1::20")
