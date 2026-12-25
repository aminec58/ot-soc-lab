"""Tests des variables du jalon 4, sur des sequences calculees a la main."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
import fenetres as f  # noqa: E402


def evt(ts, func="READ_COILS", adresse=0, quantite=4, ip="10.50.10.20", **champs):
    return {"ts": ts, "uid": "C1", "tid": int(ts * 10), "id.orig_h": ip, "id.orig_p": 40000,
            "id.resp_h": "10.50.10.10", "unit": 1, "func": func, "address": adresse,
            "quantity": quantite, **champs}


def mesures(ts, niveau):
    return evt(ts, "READ_HOLDING_REGISTERS", 0, 5, response_values=[niveau, 4, 1, 2, 9])


class TestVariables(unittest.TestCase):
    def test_trafic_normal(self):
        v = f.variables([evt(0), mesures(0.1, 500), evt(1), mesures(1.1, 512), evt(2.5)])
        self.assertEqual(v, {
            "requetes": 5, "maitres": 1, "fonctions": 2, "signatures_inconnues": 0, "units": 1,
            "ecritures": 0, "exceptions": 0, "fc1_intervalle_max": 1.5,
            "fc1_intervalle_min": 1, "fc1_ecart_type": 0.25, "niveau_amplitude": 12})
        self.assertEqual(list(v), list(f.VARIABLES))

    def test_intrus(self):
        v = f.variables([evt(0), evt(1), evt(1.2, "WRITE_SINGLE_REGISTER", 1024, 1, f.SOURCE_TEST),
                         evt(1.3, "READ_HOLDING_REGISTERS", 0, 5, f.SOURCE_TEST, unit=2,
                             exception_code="X")])
        self.assertEqual([v[k] for k in ("maitres", "ecritures", "signatures_inconnues", "units",
                                         "exceptions")], [2, 1, 1, 2, 1])

    def test_fenetre_vide(self):
        self.assertEqual(f.variables([])["fc1_intervalle_max"], f.DUREE)


class TestLecture(unittest.TestCase):
    def test_requete_ecrite_plusieurs_fois(self):
        """ICSNPP repete une requete en attente a chaque fin de connexion."""
        lignes = [evt(1, matched=False), evt(1, matched=True), evt(2, matched=False),
                  evt(2, matched=False)]
        with tempfile.TemporaryDirectory() as d:
            journal = Path(d) / "modbus_detailed.log"
            journal.write_text("".join(json.dumps(e) + "\n" for e in lignes))
            self.assertEqual([(e["ts"], e["matched"]) for e in f.lire([journal])],
                             [(1, True), (2, False)])


class TestFenetres(unittest.TestCase):
    def test_silence_de_l_ihm(self):
        """Une coupure donne des fenetres vides, pas des fenetres absentes."""
        suite = [evt(t) for t in [*range(20), *range(60, 81)]]
        vues = [w["requetes"] for w in f.decouper(suite)]
        self.assertEqual(len(vues), 13)
        self.assertIn(0, vues)

    def test_etiquette_par_requete(self):
        ihm = [evt(t) for t in range(60)]
        intrus = evt(30.5, ip=f.SOURCE_TEST)
        meme_tid_autre_heure = {**intrus, "ts": 50.5}
        journal = [{"ts": 30.49, "port": 40000, "tid": 305, "scenario": "s", "fc": 1},
                   {"ts": 30.6, "port": 40000, "tid": 999, "scenario": "s", "fc": 1}]
        suite = sorted([*ihm, meme_tid_autre_heure, intrus], key=lambda e: e["ts"])
        self.assertEqual(len(f.etiqueter(suite, journal)), 1)
        self.assertEqual([e["ts"] for e in suite if "scenario" in e], [30.5])
        for w in f.decouper(suite):
            self.assertEqual(w["scenario"], "s" if w["debut"] <= 30.5 < w["debut"] + 20 else "")


if __name__ == "__main__":
    unittest.main()
