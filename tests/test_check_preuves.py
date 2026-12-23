"""Tests de scripts/check_preuves.py dans un depot Git temporaire."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_preuves  # noqa: E402

CI = "https://github.com/aminec58/ot-soc-lab/actions/runs/51304202321"


class TestCheckPreuves(unittest.TestCase):
    def setUp(self):
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(dossier.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        Path("docs/preuves").mkdir(parents=True)
        Path("docs/preuves/sortie.txt").write_text("8 tests, 8 passed\n")
        Path("docs/preuves/README.md").write_text("index\n")
        self.git("add", ".")
        self.commit("chore: base")

    def git(self, *args):
        subprocess.run(["git", *args], check=True, capture_output=True)

    def commit(self, message):
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def controle(self, plage="HEAD~1..HEAD"):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return check_preuves.main([plage])

    def test_fichier_present(self):
        self.commit("feat: x\n\nPourquoi.\n\nPreuve: docs/preuves/sortie.txt")
        self.assertEqual(self.controle(), 0)

    def test_execution_ci(self):
        self.commit(f"feat: x\n\nPreuve: {CI}")
        self.assertEqual(self.controle(), 0)

    def test_sans_preuve(self):
        self.commit("feat: x\n\nPourquoi.")
        self.assertEqual(self.controle(), 1)

    def test_fichier_absent(self):
        self.commit("feat: x\n\nPreuve: docs/preuves/oubli.png")
        self.assertEqual(self.controle(), 1)

    def test_preuves_non_admises(self):
        for cible in ("", "aucune", "docs/preuves/", "docs/preuves/README.md", "README.md",
                      "https://example.invalid/actions/runs/1"):
            with self.subTest(cible=cible):
                self.commit(f"feat: x\n\nPreuve: {cible}")
                self.assertEqual(self.controle(), 1)

    def test_une_preuve_invalide_suffit(self):
        self.commit(f"feat: x\n\nPreuve: {CI}\nPreuve: docs/preuves/oubli.png")
        self.assertEqual(self.controle(), 1)

    def test_chaque_commit_de_la_plage(self):
        self.commit("feat: sans preuve")
        self.commit(f"feat: x\n\nPreuve: {CI}")
        self.assertEqual(self.controle("HEAD~2..HEAD"), 1)

    def test_plage_illisible(self):
        self.assertEqual(self.controle("inconnu..HEAD"), 2)


if __name__ == "__main__":
    unittest.main()
