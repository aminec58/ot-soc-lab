"""Tests des regles Zeek sur des captures synthetiques.

  python3 -m unittest tests/test_zeek_detect.py -v

Il faut Zeek (commande zeek) ou Docker ; sinon les tests sont ignores. Pour
utiliser une autre image : ZEEK_IMAGE=... Chaque capture contient le polling
normal de l'IHM, plus un seul ecart : les notices attendues sont exactement
celles de l'ecart. Aucun trafic reseau, aucun pcap versionne.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RACINE / "tests"))
from test_check_baseline import INTRUS, PLC, T0, Capture, Client, lecture  # noqa: E402

# Zeek 9.0.2, la version de la sonde.
IMAGE = os.environ.get("ZEEK_IMAGE", "zeek/zeek@sha256:"
                       "3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366")
EWS = "10.50.10.1"
CONSIGNES = (300, 800, 100, 950)


def mots(*valeurs):
    return struct.pack(f">{len(valeurs)}H", *valeurs)


def reponse_fc3(*valeurs):
    return struct.pack(">BB", 3, 2 * len(valeurs)) + mots(*valeurs)


class Trafic:
    """Polling de l'IHM, avec de vraies valeurs de registres."""

    def __init__(self, cycles=60, silence=None, retard=None, fige_a=None, trou=0,
                 accelere=None, vie=lambda n: n, demarrages=lambda n: 3,
                 periode=1, niveau=lambda n: 500 + n % 400):
        self.c = Capture()
        self.ihm = Client(self.c, T0)
        self.a_faire = []  # echanges en plus : (instant, client, arguments)
        self.cycles, self.silence, self.retard = cycles, silence, retard
        self.trou, self.accelere = trou, accelere
        self.demarrages, self.periode, self.niveau = demarrages, periode, niveau
        self.vie = vie if fige_a is None else lambda n: min(n, fige_a)

    def ajout(self, ts, *args, client=None, **kw):
        self.a_faire.append((T0 + ts, client or self.ihm, args, kw))
        return self

    def intrus(self, ts=25):
        return Client(self.c, T0 + ts, src=INTRUS)

    def capture(self):
        gigue = (0, 0.0014, -0.0014, 0.003, -0.002)
        evenements = list(self.a_faire)
        for n in range(self.cycles):
            ts = T0 + 0.01 + n * self.periode + gigue[n % 5]
            if self.silence and n >= self.silence:
                ts += self.trou
            if n == self.retard:
                ts += 0.6
            if self.accelere and n > self.accelere:
                ts -= 0.07 * (n - self.accelere)
            evenements += [
                (ts, self.ihm, (lecture(1, 0, 4), b"\x01\x01\x01"), {}),
                (ts + 0.005, self.ihm,
                 (lecture(3, 0, 5),
                  reponse_fc3(self.niveau(n), 20, self.demarrages(n), 1, self.vie(n))), {}),
            ]
            if n % 10 == 0:
                evenements.append((ts + 0.01, self.ihm,
                                   (lecture(3, 1024, 4), reponse_fc3(*CONSIGNES)), {}))
        for ts, client, args, kw in sorted(evenements, key=lambda e: e[0]):
            client.echange(ts, *args, **kw)
        return self.c


def fc6(adresse, valeur):
    return struct.pack(">BHH", 6, adresse, valeur)


def fc16(adresse, *valeurs):
    return struct.pack(">BHHB", 16, adresse, len(valeurs), 2 * len(valeurs)) + mots(*valeurs)


def ecart(pdu, reponse=None, **kw):
    """Un seul echange en plus, envoye depuis l'adresse de l'IHM."""
    return Trafic().ajout(25.5, pdu, reponse or pdu[:5], **kw)


def plusieurs(pdus, debut=22.3, pas=0.4, depuis_intrus=False, reponse=None, **kw):
    t = Trafic()
    client = t.intrus(debut - 0.1) if depuis_intrus else None
    for i, pdu in enumerate(pdus):
        t.ajout(debut + i * pas, pdu, reponse or pdu[:5], client=client, **kw)
    return t


def balayage_unit():
    t = Trafic()
    for i, unit in enumerate((0, 2, 3, 4)):
        t.ajout(22.3 + i, lecture(3, 0, 5), b"\x83\x0b", unit=unit)
    return t


def maitre_inconnu():
    t = Trafic()
    client = t.intrus()
    for i in range(3):  # une seule notice pour trois lectures
        t.ajout(25.5 + i, lecture(3, 0, 5), reponse_fc3(1, 2, 3, 1, 25 + i), client=client)
    return t


def trame_corrompue_puis_ecriture():
    """Tentative de rendre la sonde aveugle avant d'ecrire."""
    t = Trafic()
    client = t.intrus()
    t.ajout(25.5, struct.pack(">BHHB", 16, 1024, 1, 200) + mots(1), b"\x90\x03", client=client)
    t.ajout(26.5, fc6(1024, 350), fc6(1024, 350), client=client)
    return t


def lecteur_rapide():
    """Dix lectures du heartbeat en 0,5 s : la valeur ne bouge pas, l'automate va bien."""
    t = Trafic()
    client = t.intrus()
    for i in range(10):
        t.ajout(25.1 + i * 0.05, lecture(3, 0, 5), reponse_fc3(1, 2, 3, 1, 25), client=client)
    return t


def inondation():
    t = Trafic()
    for i in range(100):
        ts = 22.3 + i * 0.02
        t.ajout(ts, lecture(3, 0, 5), reponse_fc3(1, 2, 3, 1, int(ts)))
    return t


def connexions_api(source, nombre):
    """Demandes de connexion vers 8443, refusees : aucune session TLS etablie."""
    t = Trafic()
    for i in range(nombre):
        ts, port = T0 + 22.3 + i * 0.5, 45000 + i
        t.c.tcp(ts, source, port, PLC, 8443, 1000, 0x02)
        t.c.tcp(ts + 0.0001, PLC, 8443, source, port, 0, 0x14)
    return t


FC21 = b"\x15\x09\x06" + mots(4, 7, 1, 0x1234)
FC22 = b"\x16" + mots(1024, 0xFBFF, 0x0400)  # met a 1 le bit 10 de sp_bas
# nom : (trafic, notices attendues)
SCENARIOS = {
    # Trafic normal : aucune notice
    "baseline": (lambda: Trafic(cycles=600), {}),
    "retard-rattrape": (lambda: Trafic(retard=30), {}),
    # Ecritures (D01, D03, D04)
    "fc5-coil-0": (lambda: ecart(struct.pack(">BHH", 5, 0, 0xFF00)), {"Write_Cyclic": 1}),
    "fc5-coil-6": (lambda: ecart(struct.pack(">BHH", 5, 6, 0xFF00)), {"Write_Unmapped": 1}),
    "fc15-coils-0-3": (lambda: ecart(b"\x0f" + mots(0, 4) + b"\x01\x05"), {"Write_Cyclic": 1}),
    "fc6-hr-0": (lambda: ecart(fc6(0, 500)), {"Write_Cyclic": 1}),
    "fc6-hr-50": (lambda: ecart(fc6(50, 1)), {"Write_Unmapped": 1}),
    "fc6-consigne-saine": (lambda: ecart(fc6(1024, 350)), {"Write_Setpoint": 1}),
    "fc6-consigne-1001": (lambda: ecart(fc6(1027, 1001)),
                          {"Write_Setpoint": 1, "Unsafe_Setpoint": 1}),
    "fc6-consignes-croisees": (lambda: ecart(fc6(1024, 850)),
                               {"Write_Setpoint": 1, "Unsafe_Setpoint": 1}),
    "fc16-bloc-coherent": (lambda: ecart(fc16(1024, 850, 900, 100, 950)), {"Write_Setpoint": 1}),
    "fc16-a-cheval": (lambda: ecart(fc16(1022, 1, 1, 350)), {"Write_Setpoint": 1}),
    "fc21-fichier": (lambda: ecart(FC21, FC21), {"Write_Unmapped": 1}),
    "fc22-masque": (lambda: ecart(FC22, FC22),
                    {"Write_Setpoint": 1, "Unsafe_Setpoint": 1}),
    "fc23-lecture-ecriture": (lambda: ecart(b"\x17" + mots(0, 1, 1024, 1) + b"\x02" + mots(350),
                                            b"\x17\x02\x00\x01"), {"Write_Setpoint": 1}),
    "deux-valeurs-successives": (lambda: plusieurs([fc6(1024, 350), fc6(1024, 360)]),
                                 {"Write_Setpoint": 2}),
    "rafale-20-fc5": (lambda: plusieurs([struct.pack(">BHH", 5, 0, 0xFF00)] * 20),
                      {"Write_Cyclic": 1, "Write_Burst": 1}),
    # Commence avant la 20e seconde et finit apres : une fenetre fixe la couperait en deux.
    "rafale-a-cheval": (lambda: plusieurs([struct.pack(">BHH", 5, 0, 0xFF00)] * 12, 18.9, 0.2),
                        {"Write_Cyclic": 1, "Write_Burst": 1}),
    "9-ecritures-en-9-s": (lambda: plusieurs([struct.pack(">BHH", 5, 0, 0xFF00)] * 9, 20.3, 1),
                           {"Write_Cyclic": 1}),
    "5-ecritures-espacees": (lambda: plusieurs([fc6(0, n) for n in range(5)], 5.3, 11),
                             {"Write_Cyclic": 5}),
    # Periodicite (D02)
    "fc1-en-trop": (lambda: ecart(lecture(1, 0, 4), b"\x01\x01\x01"), {"Polling_Too_Early": 1}),
    # Un logiciel remplace l'IHM et lit toutes les 0,93 s au lieu de 1 s.
    "rythme-0,93-s": (lambda: Trafic(accelere=50), {"Polling_Too_Early": 1}),
    # Saut d'horloge du PC hote mesure sur le lab le 23/12 : aucune requete perdue.
    "saut-horloge-2,74-s": (lambda: Trafic(silence=30, trou=1.742), {}),
    "silence-6-s": (lambda: Trafic(silence=30, trou=5), {"Polling_Silence": 1}),
    # Reconnaissance (D05 a D09)
    "unit-2": (lambda: ecart(lecture(3, 0, 5), b"\x83\x0b", unit=2), {"Invalid_Unit_ID": 1}),
    "balayage-unit": (balayage_unit, {"Invalid_Unit_ID": 4, "Unit_ID_Scan": 1}),
    "maitre-inconnu": (maitre_inconnu, {"Unauthorized_Master": 1}),
    "fc2": (lambda: ecart(lecture(2, 0, 4), b"\x02\x01\x00"), {"Unexpected_Read_Function": 1}),
    "fc4": (lambda: ecart(lecture(4, 0, 1), b"\x84\x01"), {"Unexpected_Read_Function": 1}),
    "fc8-diagnostic": (lambda: ecart(b"\x08" + mots(0, 0), b"\x88\x01"), {"Recon_Function": 1}),
    "fc17-identification": (lambda: ecart(b"\x11", b"\x91\x01"), {"Recon_Function": 1}),
    "fc43-identification": (lambda: ecart(b"\x2b\x0e\x01\x00", b"\xab\x01"),
                            {"Recon_Function": 1}),
    "fc100-inconnu": (lambda: ecart(b"\x64\x00", b"\xe4\x01"), {"Recon_Function": 1}),
    "lecture-hors-carte": (lambda: ecart(lecture(3, 50, 20), reponse_fc3(*[0] * 20)),
                           {"Out_Of_Map_Read": 1}),
    "lecture-forme-inconnue": (lambda: ecart(lecture(3, 0, 2), reponse_fc3(500, 20)),
                               {"Unknown_Read_Signature": 1}),
    "balayage-registres": (lambda: plusieurs([lecture(3, a, 10) for a in range(100, 200, 10)],
                                             reponse=b"\x83\x02"),
                           {"Out_Of_Map_Read": 10, "Read_Scan": 1, "Exception_Scan": 1}),
    "trame-corrompue-puis-ecriture": (trame_corrompue_puis_ecriture,
                                      {"Unauthorized_Master": 1, "Malformed_Frame": 1,
                                       "Write_Setpoint": 1}),
    # Debit (D11) et etat de l'automate (D14a)
    "flood": (inondation, {"Request_Flood": 1}),
    "heartbeat-fige": (lambda: Trafic(fige_a=30), {"Heartbeat_Frozen": 1}),
    # Vu sur le lab le 30/12 : l'automate repart avec la valeur lue avant une longue coupure.
    "heartbeat-apres-coupure": (
        lambda: Trafic(silence=30, trou=60, vie=lambda n: n - (n >= 30)), {"Polling_Silence": 1}),
    "heartbeat-fige-apres-coupure": (lambda: Trafic(silence=30, trou=60, fige_a=29),
                                     {"Polling_Silence": 1, "Heartbeat_Frozen": 1}),
    "redemarrage": (lambda: Trafic(vie=lambda n: 500 + n if n < 30 else n - 30),
                    {"PLC_Restarted": 1}),
    "rebouclage-9999": (lambda: Trafic(vie=lambda n: (9970 + n) % 10000), {}),
    # Le compteur repasse a 0 pendant une coupure de l'IHM.
    "rebouclage-pendant-silence": (
        lambda: Trafic(silence=30, trou=30, vie=lambda n: (9955 + n + 30 * (n >= 30)) % 10000),
        {"Polling_Silence": 1}),
    # Cadence de la pompe (D17) : compteur de demarrages, 3 au depart.
    "pompe-normale": (lambda: Trafic(cycles=300, demarrages=lambda n: 3 + n // 118), {}),
    "pompe-trop-rapide": (lambda: Trafic(cycles=300, demarrages=lambda n: 3 + n // 60),
                          {"Pump_Short_Cycling": 1}),
    # Un demarrage a eu lieu pendant la coupure de l'IHM : son heure est inconnue.
    "pompe-apres-coupure": (
        lambda: Trafic(cycles=200, silence=60, trou=60, vie=lambda n: n + 60 * (n >= 60),
                       demarrages=lambda n: 3 + (n >= 20) + (n >= 60) + (n >= 110)),
        {"Polling_Silence": 1}),
    "pompe-compteur-reboucle": (
        lambda: Trafic(cycles=200, demarrages=lambda n: 9999 if n < 100 else 0), {}),
    # IHM ralentie (D02) et niveau fige (D18) : trouves en comparant regles et IA.
    "ihm-lente-5%": (lambda: Trafic(cycles=120, periode=1.05), {"Polling_Too_Slow": 1}),
    "ihm-lente-2%": (lambda: Trafic(cycles=120, periode=1.02), {"Polling_Too_Slow": 1}),
    "ihm-lente-29-intervalles": (lambda: Trafic(cycles=30, periode=1.05), {}),
    "niveau-fige": (lambda: Trafic(cycles=120, niveau=lambda n: 500), {"Level_Frozen": 1}),
    "niveau-fige-20-s": (
        lambda: Trafic(cycles=120, niveau=lambda n: 500 if 40 <= n < 60 else 501 + n), {}),
    # Programme arrete : une seule alerte, celle du heartbeat.
    "tout-fige": (lambda: Trafic(cycles=60, fige_a=20, niveau=lambda n: 500 + min(n, 20)),
                  {"Heartbeat_Frozen": 1}),
    # Plan d'ingenierie (D13)
    "api-machine-inconnue": (lambda: connexions_api(INTRUS, 1),
                             {"Engineering_Access_Unknown_Host": 1}),
    "api-rafale": (lambda: connexions_api(EWS, 25), {"Engineering_Burst": 1}),
    "api-refusee-depuis-ews": (lambda: connexions_api(EWS, 1), {}),
    "lecteur-rapide": (lecteur_rapide, {"Unauthorized_Master": 1}),
}

BOUCLE = """
for p in "$1"/*.pcap; do
  d="${p%.pcap}"; mkdir "$d"
  (cd "$d" && zeek -C -r "$p" "$2/ot-modbus-lab.zeek" policy/tuning/json-logs \
     >sortie.txt 2>&1; echo $? >code.txt) &
  n=$((n + 1)); [ $((n % 4)) -ne 0 ] || wait
done
wait
chmod -R a+rwX "$1"
"""


def commande_zeek(dossier):
    if shutil.which("zeek"):
        return ["sh", "-c", BOUCLE, "sh", dossier, str(RACINE / "zeek")]
    return ["docker", "run", "--rm", "--network", "none", "-v", f"{dossier}:/pcaps",
            "-v", f"{RACINE / 'zeek'}:/regles:ro", IMAGE,
            "sh", "-c", BOUCLE, "sh", "/pcaps", "/regles"]


def docker_disponible():
    return bool(shutil.which("docker")) and \
        subprocess.run(["docker", "info"], capture_output=True).returncode == 0


# En CI, l'absence de Zeek doit faire echouer le job, pas ignorer les tests.
@unittest.skipUnless(os.environ.get("CI") or shutil.which("zeek") or docker_disponible(),
                     "ni Zeek ni Docker")
class TestZeek(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dossier = tempfile.TemporaryDirectory()
        cls.addClassCleanup(dossier.cleanup)
        cls.dossier = Path(dossier.name)
        for nom, (trafic, _) in SCENARIOS.items():
            trafic().capture().ecrire(cls.dossier / f"{nom}.pcap")
        subprocess.run(commande_zeek(dossier.name), check=True)

    def notices(self, nom):
        dossier = self.dossier / nom
        sortie = (dossier / "sortie.txt").read_text()
        self.assertEqual((dossier / "code.txt").read_text().strip(), "0", sortie)
        self.assertNotIn("error", sortie)
        journal = dossier / "notice.log"
        if not journal.exists():
            return []
        return [json.loads(ligne) for ligne in journal.read_text().splitlines()]

    def test_scenarios(self):
        for nom, (_, attendu) in SCENARIOS.items():
            with self.subTest(nom):
                notices = self.notices(nom)
                vues = Counter(n["note"].removeprefix("OTModbus::") for n in notices)
                print(f"  {nom:30} {dict(vues) or 'aucune notice'}")
                self.assertEqual(vues, Counter(attendu), notices)

    def test_message_d_ecriture(self):
        ecriture, danger = self.notices("fc6-consignes-croisees")
        self.assertIn("HR 1024..1024 = 850, zone consignes", ecriture["msg"])
        self.assertIn("sp_bas 850 >= sp_haut 800", danger["msg"])
        self.assertEqual(ecriture["id.orig_h"], "10.50.10.20")

    def test_masque_calcule_sur_la_valeur_lue(self):
        self.assertIn("= 1324", self.notices("fc22-masque")[0]["msg"])  # 300 | 0x0400


if __name__ == "__main__":
    unittest.main()
