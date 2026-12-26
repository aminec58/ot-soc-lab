"""Tests du score en continu : renouvellement du journal, reprise, silence, contenu."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "ml"))
import score_stream as s  # noqa: E402
from fenetres import SOURCE_TEST, VARIABLES  # noqa: E402

PROFIL = json.loads((RACINE / "ml/profil-normal.json").read_text())
T0 = 1_798_200_000


def requete(ts, func, adresse, quantite, ip="10.50.10.20", **champs):
    return {"ts": ts, "uid": "C1", "tid": round(ts * 1000), "id.orig_h": ip,
            "id.resp_h": s.AUTOMATE, "unit": 1, "func": func, "address": adresse,
            "quantity": quantite, "matched": True, **champs}


def ihm(debut, fin):
    """Le trafic de docs/baseline.md, niveau montant puis descendant."""
    for t in range(debut, fin):
        yield requete(t + 0.1, "READ_COILS", 0, 4)
        yield requete(t + 0.2, "READ_HOLDING_REGISTERS", 0, 5,
                      response_values=[300 + 8 * abs(t % 60 - 30), 4, 1, 2, 9])
        if t % 10 == 0:
            yield requete(t + 0.3, "READ_HOLDING_REGISTERS", 1024, 4)


def noter(evenements, fin):
    sorties = []
    n = s.Noteur(PROFIL, sorties.append, prochaine=T0)
    for e in sorted(evenements, key=lambda e: e["ts"]):
        n.avancer(e["ts"])
        n.ajouter(e)
    n.avancer(fin)
    return [x for x in sorties if x["type"] == "anomalie"], \
           [x for x in sorties if x["type"] == "score"]


class TestNoteur(unittest.TestCase):
    def test_trafic_normal(self):
        anomalies, scores = noter(ihm(T0, T0 + 300), T0 + 300)
        self.assertEqual(anomalies, [])
        self.assertEqual([x["ts"] for x in scores], [T0 + 60, T0 + 120, T0 + 180, T0 + 240])

    def test_une_ecriture(self):
        intrus = requete(T0 + 100.5, "WRITE_SINGLE_REGISTER", 1024, 1, SOURCE_TEST)
        anomalies, _ = noter([*ihm(T0, T0 + 300), intrus], T0 + 300)
        self.assertEqual(len(anomalies), 1)
        a = anomalies[0]
        self.assertLessEqual(a["ts"] - intrus["ts"], s.PAS)
        self.assertEqual(len(a["variables"]), 3)
        self.assertEqual([v["nom"] for v in a["variables"]][:2], ["ecritures", "maitres"])

    def test_ihm_muette(self):
        """Sans aucune ligne, l'horloge suffit ; l'anomalie est rappelee toutes les 5 min."""
        anomalies, _ = noter(ihm(T0, T0 + 60), T0 + 700)
        self.assertEqual([a["rappel"] for a in anomalies], [False, True, True])

    def test_retard_isole(self):
        """Vu sur le lab le 25/12 a 17:00 : une requete horodatee 87 ms trop tard."""
        trafic = [{**e, "ts": e["ts"] + 0.09} if e["ts"] == T0 + 100.1 else e
                  for e in ihm(T0, T0 + 300)]
        anomalies, scores = noter(trafic, T0 + 300)
        self.assertEqual(anomalies, [])
        self.assertGreater(max(x["score"] for x in scores), PROFIL["seuil"])

    def test_ihm_ralentie(self):
        """Un rythme qui change pour de bon reste signale."""
        trafic = [{**e, "ts": T0 + (e["ts"] - T0) * 1.03} for e in ihm(T0, T0 + 300)]
        anomalies, _ = noter(trafic, T0 + 300)
        self.assertEqual([a["ts"] for a in anomalies], [T0 + s.DUREE + 4 * s.PAS])

    def test_redemarrage(self):
        """Arrete puis relance en pleine anomalie : memes lignes que sans arret."""
        trafic = [*ihm(T0, T0 + 200), requete(T0 + 100.5, "WRITE_SINGLE_COIL", 0, 1, SOURCE_TEST)]
        trafic.sort(key=lambda e: e["ts"])
        entier, coupe = [], []
        for sorties, arret in ((entier, None), (coupe, T0 + 112)):
            n = s.Noteur(PROFIL, sorties.append, prochaine=T0)
            for t in range(T0, T0 + 200):
                if t == arret:
                    etat = json.loads(json.dumps(n.etat()))
                    n = s.Noteur(PROFIL, sorties.append)
                    n.reprendre(etat)
                    for e in trafic:
                        if e["ts"] < t:
                            n.ajouter(e)
                for e in trafic:
                    if t <= e["ts"] < t + 1:
                        n.ajouter(e)
                n.avancer(t + 1)
        self.assertEqual(coupe, entier)
        self.assertEqual(sum(x["type"] == "anomalie" for x in entier), 1)

    def en_continu(self, trafic, tours):
        sorties, trafic = [], list(trafic)
        n = s.Noteur(PROFIL, sorties.append, prochaine=T0)
        for t in tours:
            while trafic and trafic[0]["ts"] <= t:
                n.ajouter(trafic.pop(0))
            n.tour(t)
        return [x for x in sorties if x["type"] != "score"]

    def test_machine_en_pause(self):
        """Vu sur le lab le 26/12 : 15 h de pause donnaient 187 anomalies d'un coup."""
        reveil = T0 + 100 + 15 * 3600
        lignes = self.en_continu([*ihm(T0, T0 + 100), *ihm(reveil, reveil + 200)],
                                 [*range(T0, T0 + 100), *range(reveil, reveil + 200)])
        self.assertEqual([x["type"] for x in lignes], ["reprise"])
        self.assertAlmostEqual(lignes[0]["duree_s"], 15 * 3600, delta=1)

    def test_vrai_silence(self):
        """L'horloge avance normalement : le silence de l'automate reste signale."""
        lignes = self.en_continu(ihm(T0, T0 + 100), range(T0, T0 + 200))
        self.assertEqual([x["type"] for x in lignes], ["anomalie"])
        self.assertLess(lignes[0]["ts"], T0 + 125)

    def test_requete_recopiee(self):
        """ICSNPP recopie les requetes en attente : le compte ne doit pas bouger."""
        trafic = list(ihm(T0, T0 + 120))
        copies = [{**e, "matched": False} for e in trafic[50:90]]
        self.assertEqual(noter(trafic + copies, T0 + 120)[0], [])

    def test_profil_d_une_autre_version(self):
        with self.assertRaises(ValueError):
            s.Noteur({"seuil": 1, "reference": {v: {} for v in list(VARIABLES)[1:]}}, print)


class TestSuivi(unittest.TestCase):
    def test_renouvellement(self):
        with tempfile.TemporaryDirectory() as d:
            journal = Path(d) / "modbus_detailed.log"
            suivi = s.Suivi(journal)
            self.assertEqual(suivi.lignes(), [])
            journal.write_text("a\nb")
            self.assertEqual(suivi.lignes(), ["a"])  # b n'est pas finie
            with open(journal, "a") as f:
                f.write("b\nfin\n")
            journal.rename(Path(d) / "archive.log")
            self.assertEqual(suivi.lignes(), ["bb", "fin"])
            journal.write_text("c\n")
            self.assertEqual(suivi.lignes(), ["c"])
            self.assertEqual(suivi.lignes(), [])
            suivi.f.close()

    def test_ligne_illisible(self):
        bonne = '{"ts": 1, "uid": "C"}'
        self.assertEqual(len(list(s.decoder(["", "{", "3", "[]", '{"ts": 1}', bonne]))), 1)


if __name__ == "__main__":
    unittest.main()
