import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch
from uuid import uuid4

from guardiao import boot, deploy, nft, policy, recovery, storage

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ApprovedPlanTests(unittest.TestCase):
    def test_round_trip_including_legacy_v03_and_all_filters(self):
        change = uuid4().hex
        for name in ("lab.yaml", "base.yaml", "ssh.yaml"):
            _, rules = storage.load(EXAMPLES / name)
            plan = nft.render(rules, transaction=change)
            self.assertEqual(boot.rebuild(plan, change), plan)
        for row in (
            {"iif": "ens1.20"}, {"src": "2001:db8::1", "dst": "2001:db8:1::/64"},
            {"proto": "icmpv6"}, {"proto": "icmp"}, {"proto": "tcp"}, {"proto": "udp"},
            {"proto": "icmpv6", "src": "::/0"}, {"proto": "tcp", "dport": 65535},
        ):
            rule = policy.parse_rule(dict(id="exemplo-1", action="drop", **row))
            plan = nft.render([rule], transaction=change)
            self.assertEqual(boot.rebuild(plan, change), plan)

    def test_reject_extra_commands_wrong_id_and_missing_logs(self):
        change = uuid4().hex
        _, rules = storage.load(EXAMPLES / "lab.yaml")
        plan = nft.render(rules, transaction=change)
        for candidate in (
            "flush ruleset\n" + plan, plan + "delete table inet vizinha\n",
            plan.replace(change, uuid4().hex), plan.replace("counter ", "counter; "),
            plan.replace("limit rate 5", "limit rate 10"), plan.replace("8080", "70000"),
        ):
            with self.assertRaises(ValueError):
                boot.rebuild(candidate, change)


@unittest.skipUnless(sys.platform == "linux", "usa flock, procfs e gravação atômica do Linux")
class BootTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "state.json"
        self.approved = self.root / uuid4().hex
        self.pending = self.root / uuid4().hex
        self.approved.mkdir()
        self.pending.mkdir()
        self.original = {"approved": self.approved.name, "pending": self.pending.name}
        recovery.save(self.state, self.original)
        recovery.save(self.pending / "meta.json", {"boot": str(uuid4())})
        self.plan = nft.render([], transaction=self.approved.name)
        self.expected = f'table inet guardiao {{\n\tcomment "guardiao:{self.approved.name}"\n}}\n'
        recovery.write(self.approved / "candidate.nft", self.plan)
        recovery.write(self.approved / "expected.nft", self.expected)
        self.mock(deploy, "_context", return_value=(self.root, None))
        self.snapshot = self.mock(recovery, "snapshot", return_value="")
        self.preview = self.mock(recovery, "run", return_value=self.expected)
        self.batch = self.mock(recovery, "batch")

    def mock(self, module, name, **options):
        task = patch.object(module, name, **options)
        self.addCleanup(task.stop)
        return task.start()

    def test_recover_only_approved_and_discard_an_old_pending(self):
        self.snapshot.side_effect = ["", self.expected]
        self.assertIn("restaurada", boot.restore())
        self.assertEqual(self.preview.call_args.kwargs["data"], self.plan)
        self.assertEqual(self.batch.call_args_list, [call(self.plan, check=True), call(self.plan)])
        self.assertEqual(recovery.read_json(self.state), self.original | {"pending": None})
        event = json.loads((self.pending / "audit.jsonl").read_text())
        self.assertEqual(event["event"], "discarded-at-boot")

    def test_dry_run_keeps_pending_and_does_not_load(self):
        self.assertIn("Simulação", boot.restore(check=True))
        self.batch.assert_called_once_with(self.plan, check=True)
        self.assertEqual(recovery.read_json(self.state), self.original)
        self.assertFalse((self.pending / "audit.jsonl").exists())

    def test_same_boot_cannot_cancel_a_pending_change(self):
        recovery.save(self.pending / "meta.json", {"boot": boot._boot_id()})
        with self.assertRaisesRegex(ValueError, "pendente nesta"):
            boot.restore()
        self.assertEqual(recovery.read_json(self.state), self.original)
        self.snapshot.assert_not_called()

    def test_old_boot_cannot_use_regular_rollback(self):
        with self.assertRaisesRegex(ValueError, "outra inicialização"):
            deploy.finish(self.pending.name, confirm=False)
        self.assertEqual(recovery.read_json(self.state), self.original)
        self.batch.assert_not_called()

    def test_no_approved_leaves_table_absent(self):
        recovery.save(self.state, self.original | {"approved": None})
        self.assertIn("Nenhuma", boot.restore())
        self.assertEqual(recovery.read_json(self.state), {"approved": None, "pending": None})
        self.preview.assert_not_called()
        self.batch.assert_not_called()

    def test_already_active_is_not_replaced(self):
        self.snapshot.return_value = self.expected
        self.assertIn("já ativa", boot.restore())
        self.batch.assert_not_called()
        self.assertIsNone(recovery.read_json(self.state)["pending"])

    def test_an_external_edit_during_the_preview_keeps_pending(self):
        self.snapshot.side_effect = [self.expected, "tabela alterada"]
        with self.assertRaisesRegex(ValueError, "durante o ensaio"):
            boot.restore()
        self.batch.assert_not_called()
        self.assertEqual(recovery.read_json(self.state), self.original)

    def test_collision_reports_failure_without_changing_state(self):
        self.snapshot.return_value = "tabela externa"
        with self.assertRaisesRegex(ValueError, "divergente"):
            boot.restore()
        self.batch.assert_not_called()
        self.assertEqual(recovery.read_json(self.state), self.original)
        self.assertIn("boot-error", (self.root / "audit.jsonl").read_text())

    def test_failed_preview_or_kernel_check_preserves_pending(self):
        self.preview.return_value = "outra política"
        with self.assertRaisesRegex(ValueError, "ensaio isolado"):
            boot.restore()
        self.batch.assert_not_called()
        self.preview.return_value = self.expected
        self.batch.side_effect = ValueError("kernel recusou")
        with self.assertRaisesRegex(ValueError, "kernel recusou"):
            boot.restore()
        self.batch.assert_called_once_with(self.plan, check=True)
        self.assertEqual(recovery.read_json(self.state), self.original)

    def test_post_load_mismatch_never_discards_pending(self):
        self.snapshot.side_effect = ["", "conteúdo inesperado"]
        with self.assertRaisesRegex(ValueError, "restaurada diverge"):
            boot.restore()
        self.assertEqual(recovery.read_json(self.state), self.original)

    def test_invalid_state_and_symlink_never_reach_kernel(self):
        for state in (
            '{"approved":null,"approved":null,"pending":null}', '{}', '[]',
            json.dumps(self.original | {"approved": "../../etc"}),
            json.dumps(self.original | {"pending": self.approved.name}),
        ):
            recovery.write(self.state, state)
            with self.assertRaises(ValueError):
                boot.restore()
        self.snapshot.assert_not_called()
        recovery.save(self.state, self.original)
        candidate = self.approved / "candidate.nft"
        candidate.unlink()
        candidate.symlink_to(self.state)
        with self.assertRaisesRegex(ValueError, "arquivo da transação"):
            boot.restore()
        self.preview.assert_not_called()
        self.batch.assert_not_called()
