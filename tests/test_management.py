import subprocess
import unittest
from unittest.mock import patch

from guardiao.management import parse_connection, preflight
from guardiao.policy import parse_rule


SESSION = dict(admin_ip="192.0.2.0/24", ssh_port=2222, iif="lan0",
               connection="192.0.2.10 45123 192.0.2.1 2222")


class ManagementTests(unittest.TestCase):
    def setUp(self):
        index = patch("guardiao.management.socket.if_nametoindex", return_value=3)
        route = patch("guardiao.management.subprocess.run")
        self.index = index.start()
        self.addCleanup(index.stop)
        self.route = route.start()
        self.addCleanup(route.stop)
        self.route.return_value.stdout = '[{"dev":"lan0"}]'

    def test_exception_for_real_client_before_subnet_drop(self):
        allow = parse_rule(dict(id="admin", action="accept", src="192.0.2.10",
                                dst="192.0.2.1", proto="tcp", dport=2222, iif="lan0"))
        drop = parse_rule(dict(id="rede", action="drop", src="192.0.2.0/24"))
        self.assertEqual(preflight([allow, drop], **SESSION), dict(
            src="192.0.2.10", sport=45123, dst="192.0.2.1", dport=2222,
            iif="lan0", admin_ip="192.0.2.0/24",
        ))
        self.assertEqual(self.route.call_args.args[0],
                         ["/usr/sbin/ip", "-j", "route", "get", "192.0.2.10", "from", "192.0.2.1"])
        with self.assertRaisesRegex(ValueError, "rede"):
            preflight([drop, allow], **SESSION)

    def test_ipv6_and_nonmatching_rules_leave_default_accept(self):
        session = SESSION | dict(admin_ip="2001:db8::10", connection="2001:0db8::10 50001 2001:db8::1 2222")
        rules = [
            parse_rule(dict(id="v4", action="drop", src="192.0.2.0/24")),
            parse_rule(dict(id="off", action="drop", enabled=False, proto="tcp")),
            parse_rule(dict(id="outra", action="drop", iif="lan0", mac="02:00:00:00:00:01",
                            proto="tcp", dport=80)),
        ]
        self.assertEqual(preflight(rules, **session)["src"], "2001:db8::10")

    def test_mac_ambiguity_stops_the_change(self):
        rule = parse_rule(dict(id="local", action="drop", iif="lan0", mac="02:00:00:00:00:01"))
        with self.assertRaisesRegex(ValueError, "MAC.*local"):
            preflight([rule], **SESSION)

    def test_bad_session_or_administrative_path(self):
        for bad in (None, "", "a 22 b 22", "192.0.2.10 22 ::1 22",
                    "192.0.2.10 0 192.0.2.1 22", "192.0.2.10 49152 192.0.2.1 65536",
                    "192.0.2.10 49152 192.0.2.1 +22", "fe80::1%eth0 123 fe80::2 22"):
            with self.subTest(connection=bad), self.assertRaises(ValueError):
                parse_connection(bad)
        for change in (dict(admin_ip="192.0.2.5"), dict(ssh_port=45123),
                       dict(admin_ip="192.0.2.10/24"), dict(iif="bad name")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                preflight([], **(SESSION | change))
        self.index.side_effect = OSError
        with self.assertRaisesRegex(ValueError, "interface"):
            preflight([], **SESSION)
        self.route.assert_not_called()

    def test_route_failure_mismatch_or_ambiguity_stops_the_change(self):
        for output in ("", "[]", '[{"dev":"wan0"}]', '[{"dev":"lan0"},{"dev":"wan0"}]'):
            self.route.return_value.stdout = output
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "rota"):
                preflight([], **SESSION)
        self.route.side_effect = subprocess.CalledProcessError(2, "ip")
        with self.assertRaisesRegex(ValueError, "rota"):
            preflight([], **SESSION)
