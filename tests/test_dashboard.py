import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from guardiao import cli, dashboard, recovery

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def start(*options):
    return dashboard.start(cli.parser().parse_args(["dashboard", *map(str, options)])).get()


def sample(when, packets=5):
    capture = json.loads((EXAMPLES / "lab-chain.json").read_text(encoding="utf-8"))
    for item in capture["nftables"]:
        for part in item.get("rule", {}).get("expr", []):
            if "counter" in part:
                part["counter"].update(packets=packets, bytes=packets * 100)
    return {"time": when, "chains": {"input": json.dumps(capture)}, "journal": ""}


class DashboardTests(unittest.TestCase):
    def test_demo_never_reads_kernel_or_journal(self):
        with patch.object(recovery, "run") as run:
            data = start()
        run.assert_not_called()
        self.assertEqual(data["mode"], "demo")
        self.assertEqual(data.keys(), {"mode", "scopes", "time"})
        self.assertEqual(set(data["scopes"]), set(recovery.TARGETS))
        self.assertEqual(data["scopes"]["routed"]["comparison"], "different")
        for scope in data["scopes"].values():
            self.assertEqual(len(scope["history"]), 100)
            self.assertTrue(scope["events"])

    def test_capture_mixes_three_scopes_without_simulated_samples(self):
        with patch.object(recovery, "run") as run:
            data = start("--capture", EXAMPLES / "lab-chain.json",
                         "--capture", f"bridge={EXAMPLES / 'bridge-chain.json'}",
                         "--capture", f"routed={EXAMPLES / 'routed-chain.json'}",
                         "--events", EXAMPLES / "events.jsonl",
                         "--policy", EXAMPLES / "lab.yaml",
                         "--policy", f"bridge={EXAMPLES / 'bridge.yaml'}")
        run.assert_not_called()
        self.assertEqual(data["mode"], "capture")
        scopes = data["scopes"]
        self.assertEqual(len(scopes["input"]["events"]), 3)
        self.assertEqual(scopes["input"]["history"], [])
        self.assertEqual(scopes["bridge"]["events"], [])
        self.assertEqual(scopes["bridge"]["comparison"], "match")
        self.assertEqual(scopes["routed"]["comparison"], "none")

    def test_invalid_options_cannot_fall_back_to_demo(self):
        path = EXAMPLES / "lab-chain.json"
        for options in (("--events", path), ("--capture", path, "--capture", f"input={path}"),
                        ("--policy", path), ("--capture", "vpn=file"), ("--capture", f"routed={path}")):
            with self.subTest(options=options), self.assertRaises(ValueError):
                start(*options)
        with patch("sys.stderr", io.StringIO()), patch.object(dashboard.webserver, "make_server") as server:
            self.assertEqual(cli.main(["dashboard", "--port", "65536"]), 2)
            server.assert_not_called()

    def test_limit_capture_size(self):
        with patch.object(dashboard, "MAX_FILE", 20), self.assertRaisesRegex(ValueError, "excede"):
            start("--capture", EXAMPLES / "lab-chain.json")

    def test_only_read_commands_and_incomplete_results(self):
        with patch.object(recovery, "run", side_effect=["{}", ValueError(), OSError(), ValueError()]) as run:
            result = dashboard.collect()
        self.assertEqual(result["chains"], {"input": "{}", "routed": None, "bridge": None})
        self.assertIsNone(result["journal"])
        self.assertEqual(run.call_count, 4)
        for call, target in zip(run.call_args_list, recovery.TARGETS.values()):
            self.assertEqual(call.args, (recovery.NFT, "-j", "list", "chain", *target))
        self.assertIn("--grep=^guardiao:", run.call_args.args)
        self.assertEqual(run.call_args.args[-2:], ("-n", "500"))

    def test_missing_chain_and_bad_events_do_not_erase_valid_readings(self):
        frame = sample(100)
        frame["journal"] = "invalid\n" + (EXAMPLES / "events.jsonl").read_text()
        frame["chains"]["bridge"] = "invalid"
        scopes = dashboard.snapshot(frame, {}, {})["scopes"]
        self.assertEqual(len(scopes["input"]["events"]), 3)
        self.assertIn("inválidas", scopes["input"]["warning"])
        for scope in ("routed", "bridge"):
            self.assertIsNone(scopes[scope]["policy"])
            self.assertEqual(scopes[scope]["history"], [])
            self.assertIn("indisponível", scopes[scope]["warning"])

    def test_delta_resets_on_counter_change_clock_gap_or_new_filter(self):
        first = dashboard.snapshot(sample(100), {}, {})
        second = dashboard.snapshot(sample(103, 7), {}, first)
        self.assertEqual(second["scopes"]["input"]["history"], [{"time": 103, "accept": 2, "drop": 8}])
        changed = sample(106, 8)
        changed["chains"]["input"] = changed["chains"]["input"].replace("8080", "8090")
        for frame in (changed, sample(106, 0), sample(103, 7), sample(200, 10)):
            third = dashboard.snapshot(frame, {}, second)
            self.assertEqual(third["scopes"]["input"]["history"], [])
        self.assertEqual(first["scopes"]["input"]["history"], [])

    def test_rolling_five_minutes(self):
        last = dashboard.snapshot(sample(600), {}, {})["scopes"]["input"]
        last["history"] = [{"time": 303}, {"time": 306}]
        self.assertEqual(dashboard.history(last, last, 603),
                         [{"time": 306}, {"time": 603, "accept": 0, "drop": 0}])

    def test_stream_interrupted_or_late_keeps_last_sample(self):
        first = dashboard.snapshot(sample(100), {}, {})
        feed = dashboard.Feed(first)
        with patch("time.monotonic", return_value=feed.updated + 20):
            self.assertIn("atrasada", feed.get()["notice"])
        for ending in (b"", b"{", b'{"chains":[],"journal":null,"time":12}'):
            feed = dashboard.Feed(first)
            stream = io.BytesIO(json.dumps(sample(103, 8)).encode() + b"\n" + ending)
            feed.follow(stream, {})
            self.assertIn("interrompida", feed.get()["notice"])
            self.assertEqual(feed.get()["time"], 103)
            self.assertEqual(feed.get()["scopes"]["input"]["history"][0]["drop"], 12)

    def test_malformed_stream_rejected_at_start(self):
        for line in (b"{}", b"[]", b"not-json", b"null"):
            with self.assertRaises(ValueError):
                dashboard.read_frame(io.BytesIO(line))
        with patch.object(dashboard, "MAX_FRAME", 64), self.assertRaises(ValueError):
            dashboard.read_frame(io.BytesIO(json.dumps(sample(100)).encode()))
