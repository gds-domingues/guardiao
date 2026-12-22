import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from guardiao import session


@unittest.skipUnless(sys.byteorder == "little", "capturas de /proc em little-endian")
class SessionTests(unittest.TestCase):
    connection = "192.0.2.10 49152 192.0.2.1 2222"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        proc = Path(temporary.name)
        self.net = proc / "net"
        self.net.mkdir()
        (self.net / "tcp").write_text("0: 010200C0:08AE 0A0200C0:C000 01 0 0 0 0 0 888\n")

        # Duas gerações do OpenSSH compartilham o transporte do mesmo cliente.
        self.links = {}
        for pid, parent, name, tick in ((30, 20, "bash", 500), (20, 10, "sshd-session", 300),
                                        (10, 1, "sshd", 200)):
            folder = proc / str(pid)
            (folder / "fd").mkdir(parents=True)
            (folder / "stat").write_text(f"{pid} (teste ) processo) S {parent} " + "0 " * 17 + str(tick))
            (folder / "fd" / "3").touch()
            self.links[folder / "exe"] = "/usr/sbin/" + name
            self.links[folder / "fd" / "3"] = "socket:[888]"

        # Não exigimos root ou suporte a links simbólicos no sistema de testes.
        stat = Path.stat
        self.binary = SimpleNamespace(st_uid=0, st_mode=0o755)

        def synthetic_stat(path, *args, **kwargs):
            if path.name == "exe":
                return self.binary
            return stat(path, *args, **kwargs)

        for mock in (
            patch.object(session, "PROC", proc),
            patch.dict(os.environ, SSH_CONNECTION=self.connection),
            patch.object(os, "getppid", return_value=30),
            patch.object(os, "readlink", side_effect=lambda path: self.links[Path(path)]),
            patch.object(Path, "stat", synthetic_stat),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def test_multiplexed_channel_keeps_original_start_time(self):
        self.assertEqual(session.verified_session(), (self.connection, 200))

    def test_ipv6_and_dual_stack(self):
        for connection, local, remote in (
            ("2001:db8::10 49152 2001:db8::1 2222", "B80D0120000000000000000001000000",
             "B80D0120000000000000000010000000"),
            (self.connection, "0000000000000000FFFF0000010200C0", "0000000000000000FFFF00000A0200C0"),
        ):
            with self.subTest(connection=connection):
                os.environ["SSH_CONNECTION"] = connection
                (self.net / "tcp").write_text("")
                (self.net / "tcp6").write_text(f"0: {local}:08AE {remote}:C000 01 0 0 0 0 0 888\n")
                self.assertEqual(session.verified_session(), (connection, 200))

    def test_missing_malformed_or_mismatched_environment(self):
        for connection in ("", "inválida", "192.0.2.10 49153 192.0.2.1 2222"):
            with self.subTest(value=connection), self.assertRaises(ValueError):
                os.environ["SSH_CONNECTION"] = connection
                session.verified_session()

    def test_matching_socket_must_be_established_and_owned_by_sshd(self):
        for state, inode in (("06", "888"), ("01", "999")):
            with self.subTest(state=state, inode=inode), self.assertRaises(ValueError):
                (self.net / "tcp").write_text(f"0: 010200C0:08AE 0A0200C0:C000 {state} 0 0 0 0 0 {inode}\n")
                session.verified_session()

    def test_untrusted_executable_named_sshd(self):
        for uid, mode in ((1000, 0o755), (0, 0o775)):
            with self.subTest(uid=uid, mode=mode), self.assertRaises(ValueError):
                self.binary.st_uid, self.binary.st_mode = uid, mode
                session.verified_session()
