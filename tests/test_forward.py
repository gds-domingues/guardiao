import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from guardiao import boot, cli, comparison, deploy, nft, policy, recovery, storage

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ForwardTests(unittest.TestCase):
    def command(self, *args, code=0):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            self.assertEqual(cli.main(list(args)), code, output.getvalue())
        return output.getvalue()

    def test_old_policy_keeps_its_exact_table_and_log_prefix(self):
        path = str(EXAMPLES / "lab.yaml")
        plan = self.command("plan", path)
        self.assertTrue(plan.startswith("create table inet guardiao\nadd chain inet guardiao input "))
        self.assertIn('log prefix "guardiao:bloqueia-web "', plan)
        self.assertNotIn("forward", plan)
        self.assertNotIn("guardiao:input:", plan)

    def test_scope_and_output_interface_are_validated_before_writing(self):
        for scope in (None, [], 1, "forward", "../input", "bridge; flush ruleset"):
            with self.assertRaises(ValueError):
                policy.validate({"scope": scope, "version": 1, "rules": []})
        row = {"id": "test", "action": "drop", "iif": "lan0"}
        for scope, oif in (("input", "lan1"), ("bridge", "lo"), ("routed", "*"),
                           ("routed", 'x" accept'), ("bridge", "a" * 16)):
            with self.assertRaises(ValueError):
                policy.parse_rule(row | {"oif": oif}, scope=scope)

    def test_precedence_tracks_direction(self):
        rule = {"id": "um", "action": "drop", "iif": "lan0", "oif": "lan1"}
        other = rule | {"id": "dois", "oif": "lan2"}
        for scope in ("routed", "bridge"):
            doc = dict(version=1, scope=scope, rules=[rule, other])
            self.assertEqual(len(policy.validate(doc)), 2)
            with self.assertRaisesRegex(ValueError, "nunca será avaliada"):
                policy.validate(doc | {"rules": [rule, other | {"oif": "lan1", "proto": "udp"}]})

    def test_cli_preserves_scope_after_edit_and_rejects_mixed_diff(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "user.yaml"
            path.write_text("version: 1\nscope: bridge\nrules: []\n")
            self.command("add", str(path), "teste", "drop", "--oif", "lan1", "--proto", "udp")
            self.assertIn("bridge guardiao_bridge forward", self.command("list", str(path)))
            self.assertIn('oifname "lan1"', self.command("plan", str(path)))
            self.command("plan", str(path), "--against", str(EXAMPLES / "routed.yaml"), code=2)
            self.command("remove", str(path), "teste")
            self.assertIn("create table bridge guardiao_bridge", self.command("plan", str(path)))

    def test_real_vm_captures_and_independent_scopes(self):
        for scope in ("bridge", "routed"):
            path = str(EXAMPLES / f"{scope}.yaml")
            capture = str(EXAMPLES / f"{scope}-chain.json")
            self.assertIn("corresponde ao plano", self.command("compare", path, capture))
            self.assertIn("bloqueia-web", self.command("status", "--scope", scope, capture))
            self.assertNotIn("bloqueia-web", self.command("status", capture))
            self.command("compare", str(EXAMPLES / "lab.yaml"), capture, code=2)
            _, rules = storage.load(Path(path))
            with self.assertRaises(ValueError):
                comparison.compare(rules, Path(capture).read_text(), scope="input")

    def test_boot_rebuild_is_bound_to_the_correct_target(self):
        change = uuid4().hex
        for scope in ("routed", "bridge"):
            _, rules = storage.load(EXAMPLES / f"{scope}.yaml")
            for selected in (rules, [], [policy.Rule("v6", "drop", proto="icmpv6")]):
                candidate = nft.render(selected, transaction=change, scope=scope)
                self.assertEqual(boot.rebuild(candidate, change, scope), candidate)
                for wrong in ("input", "routed" if scope == "bridge" else "bridge"):
                    with self.assertRaisesRegex(ValueError, "plano aprovado"):
                        boot.rebuild(candidate, change, wrong)
                with self.assertRaisesRegex(ValueError, "plano aprovado"):
                    boot.rebuild(candidate + "delete table inet guardiao\n", change, scope)

    def test_nft_handle_is_relative_to_the_family(self):
        for scope, family in (("bridge", "bridge"), ("routed", "inet"), ("input", "inet")):
            candidate = nft.render([], scope=scope)
            self.assertEqual(recovery.replace_table(7, candidate, scope),
                             f"delete table {family} handle 7\n" + candidate)
            self.assertEqual(recovery.replace_table(None, candidate, scope), candidate)
        self.assertEqual(recovery.delete_table("bridge"), "delete table bridge guardiao_bridge\n")

    def test_apply_and_confirmation_pick_the_same_scope(self):
        change = uuid4().hex
        for scope in ("bridge", "routed"):
            with patch.object(deploy, "apply", return_value=change) as apply:
                output = self.command("apply", str(EXAMPLES / f"{scope}.yaml"),
                                      "--admin-ip", "192.0.2.10", "--ssh-port", "2222",
                                      "--iif", "lan0", "--console-ready")
                self.assertEqual(apply.call_args.kwargs["scope"], scope)
                self.assertIn(f"confirm {change} --scope {scope}", output)
            with patch.object(deploy, "finish") as finish:
                self.command("confirm", change, "--scope", scope)
                finish.assert_called_once_with(change, confirm=True, scope=scope)

    def test_wrong_scope_stops_recovery_before_touching_live_rules(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(recovery, "inspect_table") as inspect:
            root = Path(tmp)
            change = uuid4().hex
            (root / change).mkdir()
            (root / change / "meta.json").write_text('{"scope":"bridge"}')
            with self.assertRaisesRegex(ValueError, "escopo"):
                recovery.restore(root, {"pending": change}, change, "manual", "routed")
            inspect.assert_not_called()
