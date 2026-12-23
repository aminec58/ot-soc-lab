"""Coherence entre les notices Zeek, les regles Wazuh et leurs echantillons.

  python3 -m unittest tests/test_wazuh_rules.py -v

Une notice sans regle resterait au niveau 3, donc invisible pour l'analyste. Ce
test ne remplace pas wazuh-logtest, qui verifie la regle reellement choisie.
"""
import json
import re
import unittest
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
WAZUH = RACINE / "siem" / "wazuh"


class TestReglesWazuh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        zeek = (RACINE / "zeek" / "ot-modbus-detect.zeek").read_text()
        bloc = re.search(r"redef enum Notice::Type \+= \{(.*?)\};", zeek, re.S)[1]
        cls.notices = Counter(re.findall(r"^\s*([A-Z]\w+),?$", bloc, re.M))
        cls.regles = ET.parse(WAZUH / "local_rules_ot.xml").getroot().findall("rule")

    def test_une_regle_par_notice(self):
        champs = [c.text for r in self.regles for c in r.findall("field[@name='note']")]
        vues = Counter(m[1] for c in champs if (m := re.fullmatch(r"\^OTModbus::(\w+)\$", c)))
        self.assertEqual(vues, self.notices)

    def test_un_echantillon_par_notice(self):
        lignes = (WAZUH / "samples" / "notice.jsonl").read_text().splitlines()
        vues = Counter(json.loads(ligne)["note"].removeprefix("OTModbus::") for ligne in lignes)
        self.assertEqual(vues, self.notices)

    def test_identifiants_uniques_et_dans_la_plage(self):
        ids = [int(r.get("id")) for r in self.regles]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(110600 <= i <= 110699 for i in ids), ids)


if __name__ == "__main__":
    unittest.main()
