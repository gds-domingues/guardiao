import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from guardiao import deploy, recovery


@unittest.skipUnless(sys.platform == "linux", "usa flock, procfs e gravação atômica do Linux")
class DeploymentTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.change = "a" * 32
        self.folder = self.root / self.change
        self.folder.mkdir()
        self.state = self.root / "state.json"
        self.peer = dict(src="192.0.2.10", dst="192.0.2.1", sport=50000, dport=2222,
                         admin_ip="192.0.2.10", iif="lan0")
        recovery.save(self.folder / "meta.json", {
            "netns": Path("/proc/self/ns/net").stat().st_ino, "previous_handle": None,
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "peer": self.peer, "loaded_ticks": 100, "deadline": 500,
        })
        recovery.write(self.folder / "before.nft", "")
        recovery.write(self.folder / "expected.nft", "proposta")
        for mock in (
            patch.object(deploy, "_context", return_value=(self.root, None)),
            patch.object(deploy, "verified_session", return_value=("conexão", 200)),
            patch.object(deploy, "preflight", return_value=self.peer | {"sport": 50001}),
            patch.object(deploy, "_prepare", return_value=(self.folder, "lote")),
            patch.object(recovery, "inspect_table", return_value=("", None)),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        self.batch = patch.object(recovery, "batch").start()
        self.run = patch.object(recovery, "run").start()
        self.addCleanup(patch.stopall)

    def apply(self):
        return deploy.apply([], admin_ip=self.peer["src"], ssh_port=2222, iif="lan0",
                            timeout=60, console_ready=True)

    def test_cannot_load_without_verified_timer(self):
        self.run.side_effect = ["", "inactive"]
        with self.assertRaisesRegex(ValueError, "temporizador"):
            self.apply()
        self.batch.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_lock_rejects_parallel_writer(self):
        with recovery.locked(self.root), self.assertRaisesRegex(ValueError, "andamento"):
            self.apply()
        self.run.assert_not_called()

    def test_external_edit_before_load_cancels_transaction(self):
        self.run.side_effect = ["", "active", ""]
        recovery.inspect_table.return_value = ("externa", 10)
        with self.assertRaisesRegex(ValueError, "mudou"):
            self.apply()
        self.batch.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_failed_batch_leaves_no_pending_change_if_table_was_absent(self):
        self.run.side_effect = ["", "active", ""]
        self.batch.side_effect = ValueError("falha do nft")
        with self.assertRaisesRegex(ValueError, "falha do nft"):
            self.apply()
        self.assertIsNone(recovery.read_json(self.state)["pending"])
        self.assertIn("restored", (self.folder / "audit.jsonl").read_text(encoding="utf-8"))

    def test_expired_confirmation_leaves_timer_armed(self):
        pending = {"approved": None, "pending": self.change}
        recovery.save(self.state, pending)
        self.run.return_value = "active"
        recovery.inspect_table.return_value = ("proposta", 10)
        with patch.object(deploy.time, "monotonic", return_value=501):
            with self.assertRaisesRegex(ValueError, "expirado"):
                deploy.finish(self.change, confirm=True)
        self.assertEqual(recovery.read_json(self.state), pending)
        self.assertFalse(any("stop" in call.args for call in self.run.call_args_list))

    def test_external_table_is_never_overwritten_during_timeout(self):
        pending = {"approved": None, "pending": self.change}
        recovery.save(self.state, pending)
        recovery.inspect_table.return_value = ("tabela de terceiros", 25)
        with self.assertRaisesRegex(ValueError, "externamente"):
            recovery.watchdog(self.folder)
        self.batch.assert_not_called()
        self.assertEqual(recovery.read_json(self.state), pending)
        self.assertIn("recovery-error", (self.folder / "audit.jsonl").read_text(encoding="utf-8"))
