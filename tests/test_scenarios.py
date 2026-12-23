"""Tests du generateur d'ecarts contre un automate factice, sur la boucle locale."""
import contextlib
import io
import json
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

RACINE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(RACINE / "tests"), str(RACINE / "tests/scenarios")]
import run as g  # noqa: E402
from automate_factice import CONSIGNES, Automate  # noqa: E402

SANS_API = [nom for nom in g.SCENARIOS if nom != "acces-api"]  # pas de TLS ici


class Base(unittest.TestCase):
    def setUp(self):
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)
        self.journal = self.dossier / "essai.jsonl"

    def commande(self, *args):
        self.sortie = io.StringIO()
        with mock.patch.object(sys, "argv", ["run.py", *map(str, args)]), \
                contextlib.redirect_stdout(self.sortie), contextlib.redirect_stderr(self.sortie):
            return g.main()


class TestLancer(Base):
    def setUp(self):
        super().setUp()
        self.automate = Automate()
        self.addCleanup(self.automate.server_close)
        self.addCleanup(self.automate.shutdown)
        threading.Thread(target=self.automate.serve_forever, daemon=True).start()
        for nom, valeur in (("CIBLE", "127.0.0.1"), ("SOURCE", "127.0.0.1"),
                            ("MODBUS", self.automate.server_address[1]),
                            ("noter", g.noter)):  # lancer() le remplace
            p = mock.patch.object(g, nom, valeur)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("builtins.input", return_value="oui")
        self.input = p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(g.time, "sleep")
        p.start()
        self.addCleanup(p.stop)

    def test_tous_les_scenarios_et_consignes_remises(self):
        code = self.commande("lancer", *SANS_API, "--journal", self.journal)
        self.assertEqual(code, 0, self.sortie.getvalue())
        lignes = self.lignes()
        self.assertEqual([j["scenario"] for j in lignes if "debut" in j], SANS_API)
        self.assertEqual(tuple(self.automate.hr[1024:]), CONSIGNES)

    def lignes(self):
        return [json.loads(ligne) for ligne in self.journal.read_text().splitlines()]

    def test_journal_des_requetes(self):
        self.commande("lancer", "ecriture-coil", "--journal", self.journal)
        requete, _ = self.lignes()
        self.assertEqual([requete[k] for k in ("scenario", "tid", "unit", "fc", "donnees")],
                         ["ecriture-coil", 1, 1, 5, "0000ff00"])
        self.assertEqual(requete["reponse"], "050000ff00")

    def test_rien_sans_confirmation(self):
        for reponse in ("", "non"):
            self.input.return_value = reponse
            self.assertEqual(self.commande("lancer", "--journal", self.journal), 2)
        self.assertFalse(self.journal.exists())

    def test_consignes_remises_si_le_scenario_echoue(self):
        with self.assertRaises(RuntimeError), g.consignes_remises() as (s, _):
            s.ecrire(1024, 850)
            raise RuntimeError
        self.assertEqual(tuple(self.automate.hr[1024:]), CONSIGNES)

    def test_arret_si_consignes_non_remises(self):
        with mock.patch.object(g, "remettre", side_effect=g.ConsignesModifiees("test")):
            code = self.commande("lancer", "ecriture-consigne", "ecriture-coil",
                                 "--journal", self.journal)
        self.assertEqual(code, 3)
        self.assertEqual([j["scenario"] for j in self.lignes() if "debut" in j],
                         ["ecriture-consigne"])

    def test_retablir(self):
        self.automate.hr[1024] = 850
        self.assertEqual(self.commande("retablir"), 0)
        self.assertEqual(tuple(self.automate.hr[1024:]), CONSIGNES)

    def test_journal_existant_garde(self):
        self.journal.write_text("ancien")
        self.assertEqual(self.commande("lancer", "--journal", self.journal), 2)
        self.assertEqual(self.journal.read_text(), "ancien")


class TestGardeFous(Base):
    def test_refus_hors_ot_test01(self):
        with mock.patch.object(g.socket, "create_connection", side_effect=OSError(99, "x")), \
                mock.patch("builtins.input", return_value="oui"):
            self.assertEqual(self.commande("lancer", "--journal", self.journal), 2)
        self.assertFalse(self.journal.exists())

    def test_adresses_du_lab(self):
        self.assertEqual((g.CIBLE, g.SOURCE), ("10.50.10.10", "10.50.10.66"))

    def test_notices_attendues_definies_dans_zeek(self):
        regles = (RACINE / "zeek/ot-modbus-detect.zeek").read_text()
        types = set(re.findall(r"^\t\t(\w+),?$", regles, re.M))
        for nom, (_, _, notices, _) in g.SCENARIOS.items():
            self.assertLessEqual(notices, types, nom)


class TestVerifier(Base):
    def verifier(self, notes, connexions=(), scenario="ecriture-consigne", erreur=None):
        def ecrire(nom, lignes):
            chemin = self.dossier / nom
            chemin.write_text("".join(json.dumps(ligne) + "\n" for ligne in lignes))
            return chemin

        essai = ecrire("e", [{"scenario": scenario, "debut": 100, "fin": 101, "erreur": erreur}])
        notice = ecrire("n", [{"ts": ts, "note": f"OTModbus::{n}", "id.orig_h": ip}
                              for ts, n, ip in notes])
        conn = ecrire("c", [{"ts": 100, "conn_state": e, "id.orig_h": g.SOURCE,
                             "id.resp_h": g.CIBLE} for e in connexions])
        return self.commande("verifier", essai, notice, conn)

    D06 = (100, "Unauthorized_Master", g.SOURCE)

    def test_detecte(self):
        self.assertEqual(self.verifier([self.D06, (100.5, "Write_Setpoint", g.SOURCE)]), 0)

    def test_absente(self):
        self.assertEqual(self.verifier([self.D06]), 1)
        self.assertIn("absent : Write_Setpoint", self.sortie.getvalue())

    def test_hors_fenetre_ou_autre_source(self):
        self.assertEqual(self.verifier([self.D06, (200, "Write_Setpoint", g.SOURCE)]), 1)
        self.assertEqual(self.verifier([self.D06, (100, "Write_Setpoint", "10.50.10.20")]), 1)

    def test_imprevue(self):
        self.assertEqual(self.verifier([self.D06, (100, "Write_Setpoint", g.SOURCE),
                                        (100, "Request_Flood", g.SOURCE)]), 1)
        self.assertIn("imprevu : Request_Flood", self.sortie.getvalue())

    def test_maitre_inconnu_obligatoire(self):
        self.assertEqual(self.verifier([(100, "Write_Setpoint", g.SOURCE)]), 1)

    def test_scenario_en_echec(self):
        self.assertEqual(self.verifier([self.D06, (100, "Write_Setpoint", g.SOURCE)],
                                       erreur="coupe"), 1)

    def test_connexions(self):
        self.assertEqual(self.verifier([self.D06], ["RSTO"] * 6, "connexions-coupees"), 0)
        self.assertEqual(self.verifier([self.D06], ["RSTO"] * 5, "connexions-coupees"), 1)


if __name__ == "__main__":
    unittest.main()
