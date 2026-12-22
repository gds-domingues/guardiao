import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from guardiao import boot, cli, comparison, deploy, management, nft, policy, storage

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SESSION = dict(admin_ip="192.0.2.10", ssh_port=2222, iif="lan0",
               connection="192.0.2.10 45123 192.0.2.1 2222")


class StatefulPolicyTests(unittest.TestCase):
    def test_policy_and_states_have_closed_vocabularies(self):
        for bad in (True, None, 0, {}, [], "deny", "accept; flush ruleset"):
            with self.assertRaises(ValueError):
                policy.validate(dict(version=1, policy=bad, rules=[]))
            with self.assertRaises(ValueError):
                policy.parse_rule(dict(id="teste", action="drop", state=bad))
        for state in policy.STATES:
            rule = policy.parse_rule(dict(id="teste", action="drop", state=state))
            self.assertIn(f"ct state {state} counter drop", nft.render([rule]))

    def test_icmpv6_types_and_arp_are_restricted(self):
        row = dict(id="v6", action="accept", proto="icmpv6")
        for bad in (True, None, "135", -1, 256, 123):
            with self.assertRaises(ValueError):
                policy.parse_rule(row | dict(icmpv6_type=bad))
        with self.assertRaises(ValueError):
            policy.parse_rule(row | dict(proto="tcp", icmpv6_type=135))
        arp = dict(id="arp", action="accept", ether_type="arp")
        for scope in ("input", "routed"):
            with self.assertRaises(ValueError):
                policy.parse_rule(arp, scope=scope)
        for extra in (dict(state="new"), dict(src="192.0.2.10"), dict(proto="udp"),
                      dict(ether_type="ip")):
            with self.assertRaises(ValueError):
                policy.parse_rule(arp | extra, scope="bridge")

    def test_conflicts_take_state_and_subtype_into_account(self):
        tcp = dict(id="aceita", action="accept", proto="tcp", state="established")
        new = tcp | dict(id="nova", state="new", dport=2222)
        nd = dict(id="nd", action="accept", proto="icmpv6", icmpv6_type=135)
        rules = [tcp, new, nd, nd | dict(id="resposta", icmpv6_type=136)]
        policy.validate(dict(version=1, policy="drop", rules=rules))
        for generic in (dict(id="todos", action="drop", proto="tcp"),
                        dict(id="todos", action="drop", proto="icmpv6")):
            with self.assertRaisesRegex(ValueError, "nunca será avaliada"):
                policy.validate(dict(version=1, rules=[generic, *rules]))

    def test_default_drop_is_logged_and_counted_exactly_once(self):
        lines = nft.instructions([], scope="bridge", default="drop")
        self.assertEqual(len(lines), 2)
        self.assertIn('log prefix "guardiao:bridge:policy-drop "', lines[0])
        self.assertEqual(lines[1], 'counter drop comment "policy-drop"')
        row = dict(id="policy-drop", action="accept", iif="lan0")
        with self.assertRaisesRegex(ValueError, "reservado"):
            policy.validate(dict(version=1, policy="drop", rules=[row]))
        # Uma regra homônima em política antiga continua aceita.
        policy.validate(dict(version=1, rules=[row]))

    def test_kernel_captures_and_boot_include_the_default_in_every_scope(self):
        for scope in ("input", "routed", "bridge"):
            doc, rules = storage.load(EXAMPLES / f"stateful-{scope}.yaml")
            self.assertEqual((doc["scope"], doc["policy"]), (scope, "drop"))
            snapshot = (EXAMPLES / f"stateful-{scope}-chain.json").read_text(encoding="utf-8")
            self.assertEqual(comparison.compare(rules, snapshot, scope=scope, default="drop"), "")
            change = uuid4().hex
            script = nft.render(rules, scope=scope, transaction=change, default="drop")
            self.assertEqual(boot.rebuild(script, change, scope), script)
            for modified in (script.replace("policy drop;", "policy accept;"),
                             script.replace("ct state related", "ct state bogus"),
                             script.replace('comment "policy-drop"', 'comment "bloqueio"')):
                with self.assertRaises(ValueError):
                    boot.rebuild(modified, change, scope)

    @patch.object(management, "_check_interface")
    def test_ssh_preflight_checks_both_states_in_order(self, _interface):
        _, rules = storage.load(EXAMPLES / "stateful-input.yaml")
        management.preflight(rules, default="drop", **SESSION)
        for missing in ("new", "established"):
            partial = [r for r in rules if r.state != missing]
            with self.assertRaisesRegex(ValueError, missing):
                management.preflight(partial, default="drop", **SESSION)
            deny = policy.Rule(id="nega", action="drop", state=missing)
            with self.assertRaisesRegex(ValueError, "nega"):
                management.preflight([deny, *rules], **SESSION)
        with self.assertRaisesRegex(ValueError, "new"):
            management.preflight([], default="drop", **SESSION)


class StatefulCliTests(unittest.TestCase):
    def call(self, *args, code=0):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            result = cli.main(list(args))
        self.assertEqual(result, code, out.getvalue())
        return out.getvalue()

    def test_policy_changes_show_in_preview_and_rejected_edits_are_atomic(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rules.yaml"
            base = str(EXAMPLES / "base.yaml")
            path.write_bytes(Path(base).read_bytes())
            name = str(path)
            self.call("set-policy", name, "drop")
            diff = self.call("plan", name, "--against", base)
            self.assertIn("policy accept;", diff)
            self.assertIn("policy drop;", diff)
            self.call("add", name, "resposta", "accept", "--state", "established")
            self.call("add", name, "vizinho", "accept", "--proto", "icmpv6", "--icmpv6-type", "135")
            output = self.call("list", name)
            self.assertIn("ct state established", output)
            self.assertIn("icmpv6 type 135", output)
            previous = path.read_bytes()
            self.call("add", name, "arp", "accept", "--ether-type", "arp", code=2)
            self.assertEqual(path.read_bytes(), previous)

    def test_explain_existing_versus_new_for_the_same_service(self):
        args = ("explain", str(EXAMPLES / "stateful-input.yaml"),
                "--src", "192.0.2.10", "--dst", "192.0.2.1", "--iif", "lan0",
                "--proto", "tcp", "--dport", "8081")
        self.assertIn("policy-drop", self.call(*args, "--state", "new"))
        self.assertIn("regra established", self.call(*args, "--state", "established"))
        self.assertIn("--state", self.call(*args, code=2))

    def test_apply_passes_default_and_scope_to_transaction(self):
        with patch.object(deploy, "apply", return_value=uuid4().hex) as apply:
            self.call("apply", str(EXAMPLES / "stateful-routed.yaml"), "--admin-ip",
                      "192.0.2.10", "--ssh-port", "2222", "--iif", "lan0", "--console-ready")
            self.assertEqual(apply.call_args.kwargs["default"], "drop")
            self.assertEqual(apply.call_args.kwargs["scope"], "routed")
