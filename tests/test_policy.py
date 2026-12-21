import unittest

from guardiao.nft import render
from guardiao.policy import parse_rule, validate


def policy(*rules):
    return validate({"version": 1, "rules": list(rules)})


class PolicyTests(unittest.TestCase):
    def test_invalid_inputs(self):
        defaults = {"id": "lab", "action": "drop", "proto": "tcp"}
        for extra in (
            {"src": "192.0.2.500"}, {"src": "192.0.2.40/24"},
            {"src": "fe80::1%eth0"}, {"src": "10.0.0.1", "dst": "::1"},
            {"proto": "icmp", "dst": "::1"}, {"proto": "icmpv6", "src": "192.0.2.1"},
            {"mac": "02:00:00:00:00:10"}, {"iif": "lan0", "mac": "00:FF"},
            {"mac": "ff:ff:ff:ff:ff:ff", "iif": "lan0"}, {"iif": "lo", "mac": "02:00:00:00:00:10"},
            {"dport": 0}, {"dport": 65536}, {"dport": True}, {"dport": "22"},
            {"dport": 80, "proto": "icmp"}, {"proto": "tcp; accept"},
            {"id": 'x" drop'}, {"iif": 'lan0" accept'}, {"src": None},
            {"action": "reject"}, {"enabled": "false"}, {"porrt": 80},
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                parse_rule(defaults | extra)
        with self.assertRaises(ValueError):
            parse_rule({"id": "tudo", "action": "drop"})

    def test_specific_allow_must_precede_broad_drop(self):
        broad = {"id": "rede", "action": "drop", "src": "192.0.2.0/24"}
        narrow = {"id": "host", "action": "accept", "src": "192.0.2.20", "proto": "tcp"}
        with self.assertRaisesRegex(ValueError, "host.*rede"):
            policy(broad, narrow)
        self.assertLess(render(policy(narrow, broad)).index("counter accept"),
                        render(policy(narrow, broad)).index("counter drop"))
        policy(broad, narrow | {"src": "2001:db8::1"})
        policy(broad, narrow | {"enabled": False})

    def test_duplicate_id_even_when_disabled(self):
        original = {"id": "lab", "action": "drop", "src": "192.0.2.1"}
        with self.assertRaisesRegex(ValueError, "repetido"):
            policy(original, original | {"enabled": False})

    def test_log_limit_does_not_limit_drop(self):
        rules = policy({"id": "web", "src": "2001:db8::/64", "action": "drop",
                        "proto": "tcp", "dport": 443})
        log, verdict = render(rules).splitlines()[-2:]
        self.assertIn("limit rate", log)
        self.assertIn('log prefix "guardiao:web "', log)
        self.assertIn("ip6 saddr 2001:db8::/64 tcp dport 443 counter drop", verdict)
        self.assertNotIn("limit", verdict)
        self.assertNotIn("flush", render(rules))

    def test_protocol_without_port(self):
        self.assertIn("meta nfproto ipv6 meta l4proto 58", render(policy(
            {"id": "v6", "action": "accept", "proto": "icmpv6"}
        )))
