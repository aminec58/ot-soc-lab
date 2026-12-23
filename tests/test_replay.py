"""Tests de scripts/replay.sh sur des captures synthetiques.

  python3 -m unittest tests/test_replay.py -v

Il faut Docker, ou Zeek et jq ; sinon les tests sont ignores.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "tests"))
from test_zeek_detect import IMAGE, SCENARIOS, docker_disponible  # noqa: E402

LOCAL = bool(shutil.which("zeek") and shutil.which("jq"))


@unittest.skipUnless(os.environ.get("CI") or LOCAL or docker_disponible(), "ni Zeek ni Docker")
class TestReplay(unittest.TestCase):
    def setUp(self):
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)

    def rejouer(self, nom):
        if LOCAL:
            commande = [str(RACINE / "scripts" / "replay.sh"), str(self.dossier / nom)]
        else:
            commande = ["docker", "run", "--rm", "--network", "none", "-v", f"{RACINE}:/depot:ro",
                        "-v", f"{self.dossier}:/pcaps:ro", IMAGE,
                        "/depot/scripts/replay.sh", f"/pcaps/{nom}"]
        r = subprocess.run(commande, capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def scenario(self, nom):
        SCENARIOS[nom][0]().capture().ecrire(self.dossier / "c.pcap")
        return self.rejouer("c.pcap")

    def test_baseline(self):
        code, sortie = self.scenario("baseline")
        self.assertEqual(code, 0, sortie)
        # 600 cycles : memes totaux que check_baseline.py sur la meme capture.
        self.assertRegex(sortie, r"600 REQ READ_COILS\n")
        self.assertRegex(sortie, r"660 REQ READ_HOLDING_REGISTERS\n")
        self.assertIn("10.50.10.20 : moyenne 1.0000 s", sortie)
        self.assertRegex(sortie, r"Notices des regles OT \(notice.log\)\n  aucune")

    def test_ecart(self):
        code, sortie = self.scenario("unit-2")
        self.assertEqual(code, 1, sortie)
        self.assertRegex(sortie, r"1 OTModbus::Invalid_Unit_ID")
        self.assertRegex(sortie, r"1 GATEWAY_TARGET_DEVICE_FAILED_TO_RESPOND")

    def test_capture_absente(self):
        code, sortie = self.rejouer("absente.pcap")
        self.assertEqual(code, 2, sortie)
        self.assertIn("capture illisible", sortie)

    def test_fichier_qui_n_est_pas_une_capture(self):
        (self.dossier / "faux.pcap").write_text("texte")
        code, sortie = self.rejouer("faux.pcap")
        self.assertEqual(code, 2, sortie)


if __name__ == "__main__":
    unittest.main()
