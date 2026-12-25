"""La matrice de couverture dit la meme chose que le code.

  python3 -m unittest tests/test_matrice.py -v
"""
import json
import re
import sys
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "tests/scenarios"))
import run  # noqa: E402


class TestMatrice(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        texte = (RACINE / "docs/matrice-couverture.md").read_text()
        cls.lignes = [[c.strip() for c in ligne.strip("|").split("|")]
                      for ligne in texte.splitlines() if re.match(r"\| D\d\d", ligne)]
        cls.regles = ET.parse(RACINE / "siem/wazuh/local_rules_ot.xml").getroot().findall("rule")

    def test_chaque_notice_a_sa_regle_et_son_niveau(self):
        code = {}
        for r in self.regles:
            for c in r.findall("field[@name='note']"):
                if m := re.fullmatch(r"\^OTModbus::(\w+)\$", c.text):
                    code[m[1]] = f"{r.get('id')} ({r.get('level')})"
        matrice = {ligne[1].strip("`"): ligne[2] for ligne in self.lignes if ligne[0] != "D12"}
        self.assertEqual(matrice, code)

    def test_regles_sur_conn_log(self):
        code = {f"{r.get('id')} ({r.get('level')})" for r in self.regles if r.get("frequency")}
        self.assertEqual({ligne[2] for ligne in self.lignes if ligne[0] == "D12"}, code)

    def test_techniques(self):
        echantillons = (RACINE / "siem/wazuh/samples/notice.jsonl").read_text().splitlines()
        code = {n["note"].removeprefix("OTModbus::"): set(n["sub"].split(","))
                for n in map(json.loads, echantillons)}
        matrice = {ligne[1].strip("`"): set(ligne[3].split(", "))
                   for ligne in self.lignes if ligne[0] != "D12"}
        self.assertEqual(matrice, code)

    def test_scenarios(self):
        for ligne in self.lignes:
            for nom in re.findall(r"`([a-z-]+)`", ligne[4]):
                if nom.startswith("ot-"):
                    continue
                with self.subTest(nom):
                    attendues, notice = run.SCENARIOS[nom][2], ligne[1].strip("`")
                    if ligne[0] != "D12":
                        self.assertIn(notice, attendues)
        cites = {nom for ligne in self.lignes for nom in re.findall(r"`([a-z-]+)`", ligne[4])}
        self.assertEqual(set(run.SCENARIOS) - cites, set())


if __name__ == "__main__":
    unittest.main()
