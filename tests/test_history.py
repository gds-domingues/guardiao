import json
import os
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

from guardiao import deploy, history, nft, recovery


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = {"approved": None, "pending": None}
        (self.root / "state.json").write_text(json.dumps(self.state))
        for mock in (
            patch.object(deploy, "_context", return_value=(self.root, None)),
            patch.object(recovery, "locked", side_effect=lambda _: nullcontext(self.state)),
        ):
            mock.start()
            self.addCleanup(mock.stop)

    def transaction(self, day, result="confirmed", *, before=""):
        # Os IDs têm ordem inversa à das datas de criação.
        folder = self.root / f"{100 - day:032x}"
        folder.mkdir(mode=0o700)
        script = nft.render([], transaction=folder.name)
        events = ["prepared", "applied"] + ([result] if result else [])
        utc = f"2026-01-{day:02}T10:00:00+00:00"
        rows = [json.dumps(dict(event=e, utc=utc, detail="reservado")) for e in events]
        files = {
            "candidate.nft": script, "expected.nft": script,
            "before.nft": before, "restore.nft": recovery.DELETE + before,
            "counters.json": json.dumps({"nftables": []} if before else None),
            "meta.json": json.dumps(dict(peer={}, boot="anterior", had_table=bool(before))),
            "audit.jsonl": "\n".join(rows) + "\n", "recover.py": "# cópia",
        }
        for name, data in files.items():
            (folder / name).write_text(data, encoding="utf-8")
        return folder

    def test_history_reports_state_and_utc_without_private_details(self):
        self.assertIn("Nenhuma", history.show())
        old = self.transaction(1)
        self.state["approved"] = self.transaction(2).name
        self.transaction(3, "restored")
        self.transaction(4, "discarded-at-boot")
        self.transaction(5, None)
        self.state["pending"] = self.transaction(6, None).name
        report = history.show()
        self.assertIn("UTC", report)
        self.assertIn("2026-01-06", report.splitlines()[1])
        self.assertIn(self.state["pending"] + "\tpendente", report)
        self.assertIn(self.state["approved"] + "\taprovada atual", report)
        self.assertIn(old.name + "\taprovada anterior", report)
        self.assertIn("revertida", report)
        self.assertIn("descartada na inicialização", report)
        self.assertIn("tentativa sem conclusão", report)
        self.assertNotIn("reservado", report)

    def test_preview_and_execution_keep_protected_and_newest_additional(self):
        approved = self.transaction(1)
        pending = self.transaction(2, None)
        self.state.update(approved=approved.name, pending=pending.name)
        old = [self.transaction(3), self.transaction(4, "restored", before="table inet guardiao {}\n"),
               self.transaction(5, "discarded-at-boot")]
        newest = self.transaction(6)
        preview = history.prune(keep=1)
        self.assertIn("Simulação", preview)
        for folder in old:
            self.assertIn(folder.name, preview)
            self.assertTrue(folder.is_dir())
        history.prune(keep=1, execute=True)
        for folder in old:
            self.assertFalse(folder.exists())
        for folder in (approved, pending, newest):
            self.assertNotIn(folder.name, preview)
            self.assertTrue(folder.is_dir())
        self.assertIn("Nenhuma", history.prune(keep=1, execute=True))

    def test_default_and_invalid_keep(self):
        folders = [self.transaction(day) for day in range(1, 12)]
        for keep in (0, -1, True, 1.5):
            with self.assertRaisesRegex(ValueError, "keep"):
                history.prune(keep=keep, execute=True)
        preview = history.prune()
        self.assertIn(folders[0].name, preview)
        self.assertTrue(all(f.is_dir() for f in folders))
        self.assertTrue(all(f.name not in preview for f in folders[1:]))

    def test_incomplete_and_unknown_data_never_count_or_get_removed(self):
        (self.transaction(1) / "unknown").touch()
        (self.transaction(2) / "recover.py").unlink()
        (self.transaction(3) / "candidate.nft").write_text("outro plano")
        (self.transaction(4) / "audit.jsonl").write_text("{}")
        (self.transaction(5) / "meta.json").write_text("{")
        (self.transaction(6) / "counters.json").write_text("[]")
        self.transaction(7, None)
        self.transaction(8, "recovery-error")
        self.transaction(9, "evento-futuro")
        self.transaction(10).rename(self.root / "outra-pasta")
        protected = self.transaction(11)
        self.state["approved"] = protected.name
        (protected / "meta.json").unlink()
        old = self.transaction(12)
        self.transaction(13)
        (self.transaction(14) / "audit.jsonl").write_text("inválida")
        self.assertIn("aprovada atual (revisar)", history.show())
        paths = set(self.root.iterdir())
        history.prune(keep=1, execute=True)
        self.assertEqual(set(self.root.iterdir()), paths - {old})

    def test_missing_state_prevents_cleanup(self):
        old = self.transaction(1)
        self.transaction(2)
        (self.root / "state.json").unlink()
        with self.assertRaisesRegex(ValueError, "state.json"):
            history.prune(keep=1, execute=True)
        self.assertTrue(old.exists())

    @unittest.skipUnless(os.name == "posix", "links no sistema de arquivos Linux")
    def test_links_do_not_expose_other_paths(self):
        destination = self.transaction(1)
        elsewhere = self.root / "outro"
        destination.rename(elsewhere)
        destination.symlink_to(elsewhere, target_is_directory=True)
        linked = self.transaction(2) / "recover.py"
        linked.unlink()
        linked.symlink_to(elsewhere / "recover.py")
        hard = self.transaction(3) / "recover.py"
        hard.unlink()
        os.link(elsewhere / "recover.py", hard)
        self.transaction(4)
        self.assertIn("Nenhuma", history.prune(keep=1, execute=True))
        self.assertTrue(destination.is_symlink())
        self.assertTrue(linked.is_symlink())
        self.assertEqual(hard.stat().st_nlink, 2)
