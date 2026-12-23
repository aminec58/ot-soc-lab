"""Tests de scripts/check_baseline.py sur des captures synthetiques.

  python3 -m unittest discover -s tests -v

Chaque capture est fabriquee en memoire : aucun trafic reseau, aucun pcap versionne.
"""
import contextlib
import io
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_baseline  # noqa: E402

IHM, PLC, INTRUS = "10.50.10.20", "10.50.10.10", "10.50.10.66"
T0 = 1_798_000_000


def lecture(fc, adresse, quantite):
    return struct.pack(">BHH", fc, adresse, quantite)


class Capture:
    """Fabrique une conversation Modbus/TCP, puis l'ecrit en pcap."""

    def __init__(self):
        self.paquets = []

    def tcp(self, ts, src, sport, dst, dport, seq, drapeaux, donnees=b""):
        t = struct.pack(">HHIIBBHHH", sport, dport, seq % 2**32, 0, 5 << 4, drapeaux, 0, 0, 0)
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(donnees), 0, 0x4000, 64, 6, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
        trame = b"\0" * 12 + b"\x08\x00" + ip + t + donnees
        self.paquets.append((ts, trame.ljust(60, b"\0")))  # bourrage Ethernet

    def ecrire(self, chemin, paquets=None):
        with open(chemin, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, trame in sorted(paquets or self.paquets, key=lambda p: p[0]):
                us = round(ts * 1e6)
                f.write(struct.pack("<IIII", us // 10**6, us % 10**6, len(trame), len(trame)))
                f.write(trame)


class Client:
    def __init__(self, capture, ts, src=IHM, sport=40000, seq=1000, syn=True):
        self.c, self.src, self.sport = capture, src, sport
        self.seq, self.seq_plc, self.transaction = seq, 5000, 0
        if syn:
            capture.tcp(ts, src, sport, PLC, 502, seq, 0x02)
            capture.tcp(ts + 0.0001, PLC, 502, src, sport, 4999, 0x12)
            self.seq += 1

    def echange(self, ts, pdu, reponse=None, unit=1):
        """Envoie une requete ; reponse=False simule un automate muet."""
        self.transaction = (self.transaction + 1) % 2**16
        requete = struct.pack(">HHHB", self.transaction, 0, len(pdu) + 1, unit) + pdu
        self.c.tcp(ts, self.src, self.sport, PLC, 502, self.seq, 0x18, requete)
        self.seq += len(requete)
        if reponse is False:
            return
        reponse = reponse or bytes([pdu[0], 2, 0, 0])
        trame = struct.pack(">HHHB", self.transaction, 0, len(reponse) + 1, unit) + reponse
        self.c.tcp(ts + 0.0015, PLC, 502, self.src, self.sport, self.seq_plc, 0x18, trame)
        self.seq_plc += len(trame)


def polling(cycles=60, gel_a=None, periode=1.0, seq=1000, ajout=None):
    """Trafic conforme de l'IHM.

    gel_a : decale la suite de 5 s a partir de ce cycle.
    ajout : arguments d'un echange de plus, emis par l'IHM au milieu du cycle 30.
    """
    c = Capture()
    ihm = Client(c, T0, seq=seq)
    for n in range(cycles):
        ts = T0 + 0.01 + n * periode + (5 if gel_a is not None and n >= gel_a else 0)
        ihm.echange(ts, lecture(1, 0, 4))
        ihm.echange(ts + 0.005, lecture(3, 0, 5))
        if n % 10 == 0:
            ihm.echange(ts + 0.01, lecture(3, 1024, 4))
        if ajout and n == 30:
            ihm.echange(ts + 0.5, *ajout)
    return c


class TestCheckBaseline(unittest.TestCase):
    def setUp(self):
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        self.dossier = Path(dossier.name)

    def lancer(self, *fichiers, options=()):
        sortie = io.StringIO()
        with contextlib.redirect_stdout(sortie), contextlib.redirect_stderr(sortie):
            code = check_baseline.main([*map(str, fichiers), *options])
        return code, sortie.getvalue()

    def analyser(self, capture, options=()):
        chemin = self.dossier / "c.pcap"
        capture.ecrire(chemin)
        return self.lancer(chemin, options=options)

    def attendre_ecart(self, capture, texte, options=()):
        code, sortie = self.analyser(capture, options)
        self.assertEqual(code, 1, sortie)
        self.assertIn(texte, sortie)
        return sortie

    def test_polling_conforme(self):
        code, sortie = self.analyser(polling())
        self.assertEqual(code, 0, sortie)
        self.assertIn("126 requetes, 126 reponses, 1 session(s) TCP", sortie)

    def test_ecriture_meme_depuis_l_ihm(self):
        c = polling(ajout=(struct.pack(">BHH", 6, 1025, 1000),))
        self.attendre_ecart(c, "1 ecritures : station en lecture seule")

    def test_maitre_non_autorise(self):
        c = polling()
        Client(c, T0 + 20, src=INTRUS).echange(T0 + 20.1, lecture(3, 0, 5))
        sortie = self.attendre_ecart(c, f"maitre non autorise : {INTRUS}")
        self.assertIn("2 sessions TCP", sortie)

    def test_connexion_sans_requete(self):
        c = polling()
        c.tcp(T0 + 20, INTRUS, 50000, PLC, 502, 1, 0x02)
        self.attendre_ecart(c, f"maitre non autorise : {INTRUS}")

    def test_autre_unit_id_et_exception(self):
        c = polling(ajout=(lecture(3, 0, 5), b"\x83\x0b", 2,))
        sortie = self.attendre_ecart(c, "1 exceptions 0x0B (unit 2, FC3)")
        self.assertIn("signature hors baseline : unit 2, FC3", sortie)

    def test_lecture_hors_plage_habituelle(self):
        c = polling(ajout=(lecture(3, 100, 10),))
        self.attendre_ecart(c, "signature hors baseline : unit 1, FC3, adresse 100")

    def test_code_fonction_diagnostic(self):
        c = polling(ajout=(b"\x2b\x0e\x01\x00",))
        self.attendre_ecart(c, "FC43")

    def test_gel_de_vm(self):
        self.attendre_ecart(polling(gel_a=30), "ruptures de periodicite, la pire de 6.000 s")

    def test_periode_derivee(self):
        self.attendre_ecart(polling(periode=1.1), "periode moyenne 1.1000 s au lieu de 1 s")

    def test_signature_absente(self):
        c = Capture()
        ihm = Client(c, T0)
        for n in range(30):
            ihm.echange(T0 + n + 0.01, lecture(1, 0, 4))
        self.attendre_ecart(c, "signature attendue absente : unit 1, FC3, adresse 1024")

    def test_requete_sans_reponse(self):
        c = polling(ajout=(lecture(3, 0, 5), False,))
        self.attendre_ecart(c, "1 requetes sans reponse")

    def test_retransmission_non_comptee_deux_fois(self):
        c = polling()
        ts, trame = c.paquets[2]
        c.paquets.append((ts + 0.0005, trame))
        code, sortie = self.analyser(c)
        self.assertEqual(code, 0, sortie)
        self.assertIn("126 requetes", sortie)
        self.assertIn("1 retransmissions", sortie)

    def test_trame_en_deux_segments_et_dans_le_desordre(self):
        c = polling()
        ts, trame = c.paquets[2]
        seq = struct.unpack_from(">I", trame, 38)[0]
        donnees = trame[54:66]
        del c.paquets[2]
        c.tcp(ts, IHM, 40000, PLC, 502, seq + 5, 0x18, donnees[5:])
        c.tcp(ts + 0.0002, IHM, 40000, PLC, 502, seq, 0x18, donnees[:5])
        code, sortie = self.analyser(c)
        self.assertEqual(code, 0, sortie)
        self.assertIn("126 requetes", sortie)

    def test_numero_de_sequence_qui_reboucle(self):
        code, sortie = self.analyser(polling(seq=2**32 - 100))
        self.assertEqual(code, 0, sortie)

    def test_paquets_perdus_par_la_capture(self):
        c = polling()
        del c.paquets[100]
        self.attendre_ecart(c, "trous dans la capture")

    def test_reconnexion(self):
        c = polling()
        Client(c, T0 + 59.5, seq=900000)  # meme port source, nouvelle session
        self.attendre_ecart(c, "2 sessions TCP")

    def test_fichiers_de_rotation(self):
        c = polling()
        paquets = sorted(c.paquets, key=lambda p: p[0])
        a, b = self.dossier / "z.pcap", self.dossier / "a.pcap"
        c.ecrire(a, paquets[:101])
        c.ecrire(b, paquets[101:])
        code, sortie = self.lancer(b, a)
        self.assertEqual(code, 0, sortie)
        self.assertIn("126 requetes", sortie)

    def test_duree_insuffisante(self):
        self.attendre_ecart(polling(), "24 h demandees", options=("--duree-min", "24"))

    def test_fichier_illisible(self):
        chemin = self.dossier / "x.pcap"
        chemin.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\0" * 40)
        code, sortie = self.lancer(chemin)
        self.assertEqual(code, 2)
        self.assertIn("pcapng", sortie)

    def test_percentile(self):
        valeurs = [float(n) for n in range(1, 1001)]
        self.assertEqual(check_baseline.percentile(valeurs, 99.9), 999.0)
        self.assertEqual(check_baseline.percentile(valeurs, 99), 990.0)


if __name__ == "__main__":
    unittest.main()
