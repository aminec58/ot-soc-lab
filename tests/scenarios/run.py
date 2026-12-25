#!/usr/bin/env python3
"""Generateur d'ecarts du lab OT-SOC, a lancer depuis ot-test01 uniquement.

Provoque un ecart a la fois pour verifier que la sonde Zeek le signale.

  run.py lister                        scenarios et notices attendues
  run.py lancer --journal essai.jsonl  joue les scenarios un par un
  run.py verifier essai.jsonl notice.log conn.log
                                                  compare a ce que Zeek a vu
  run.py retablir                      remet les consignes de reference

Garde-fous : la cible et l'adresse source sont fixees dans le code, sans option pour
les changer. « lancer » demande confirmation. Les consignes modifiees sont remises,
puis relues, a chaque scenario.

Le journal contient une ligne par scenario et une par requete (heure, port source,
transaction, unit, code fonction, contenu, reponse), pour retrouver chaque requete
dans modbus.log.

Code retour : 0 correct, 1 ecart non detecte ou scenario en echec, 2 lancement
impossible, 3 consignes non retablies.
"""
import argparse
import json
import signal
import socket
import ssl
import struct
import sys
import time
from collections import Counter
from contextlib import contextmanager
from functools import partial
from pathlib import Path

CIBLE = "10.50.10.10"
SOURCE = "10.50.10.66"
MODBUS, API = 502, 8443
SP = 1024
REFERENCE = [300, 800, 100, 950]  # sp_bas, sp_haut, sp_tb, sp_th


class Refus(Exception):
    """Reponse d'exception de l'automate, normale pour plusieurs scenarios."""


class ConsignesModifiees(Exception):
    pass


def mots(*valeurs):
    return struct.pack(f">{len(valeurs)}H", *valeurs)


def ouvrir(port):
    # Sur une autre machine que ot-test01, l'adresse source n'existe pas : echec.
    return socket.create_connection((CIBLE, port), timeout=3, source_address=(SOURCE, 0))


def noter(**champs):
    """Remplacee par lancer() pour ecrire dans le journal."""


class Session:
    """Session Modbus/TCP minimale. pymodbus refuserait d'envoyer une trame invalide."""

    def __enter__(self):
        self.s, self.tid = ouvrir(MODBUS), 0
        self.port = self.s.getsockname()[1]
        return self

    def __exit__(self, *_):
        self.s.close()

    def recevoir(self, n):
        donnees = b""
        while len(donnees) < n:
            bloc = self.s.recv(n - len(donnees))
            if not bloc:
                raise ConnectionError("session fermee par l'automate")
            donnees += bloc
        return donnees

    def demander(self, pdu, unit=1):
        self.tid += 1
        requete = {"ts": time.time(), "port": self.port, "tid": self.tid, "unit": unit,
                   "fc": pdu[0], "donnees": pdu[1:].hex()}
        reponse = b""
        try:
            self.s.sendall(struct.pack(">HHHB", self.tid, 0, len(pdu) + 1, unit) + pdu)
            longueur = struct.unpack(">HHHB", self.recevoir(7))[2]
            reponse = self.recevoir(longueur - 1)
        finally:
            noter(**requete, reponse=reponse.hex())
        if reponse[0] & 0x80:
            raise Refus(f"FC{pdu[0]} unit {unit} : exception 0x{reponse[1]:02X}")
        return reponse

    def essayer(self, pdu, unit=1):
        """L'ecart est dans la requete : un refus de l'automate ne change rien."""
        try:
            self.demander(pdu, unit)
        except Refus as e:
            print(f"    {e}")

    def lire(self, adresse, nombre):
        return list(struct.unpack(f">{nombre}H",
                                  self.demander(b"\x03" + mots(adresse, nombre))[2:]))

    def ecrire(self, adresse, *valeurs):
        self.demander(b"\x10" + mots(adresse, len(valeurs)) + bytes([2 * len(valeurs)]) +
                      mots(*valeurs))


def remettre(consignes):
    """Session neuve : celle du scenario peut etre coupee."""
    try:
        with Session() as s:
            s.ecrire(SP, *consignes)
            relues = s.lire(SP, 4)
    except (OSError, Refus) as e:
        raise ConsignesModifiees(f"consignes a remettre a {consignes} : {e}") from e
    if relues != consignes:
        raise ConsignesModifiees(f"consignes relues {relues}, attendu {consignes}")


@contextmanager
def consignes_remises():
    with Session() as s:
        avant = s.lire(SP, 4)
        print(f"    consignes avant : {avant}")
        try:
            yield s, avant
        finally:
            remettre(avant)
            print(f"    consignes relues : {avant}")


# --- Scenarios ------------------------------------------------------------------


def ecriture_consigne():
    with consignes_remises() as (s, sp):
        s.demander(b"\x06" + mots(SP, sp[0] + 10))
        time.sleep(1)


def consigne_dangereuse():
    with consignes_remises() as (s, sp):
        s.demander(b"\x06" + mots(SP, sp[1] + 50))  # demarrage pompe au-dessus de l'arret
        time.sleep(1)


def ecriture_deguisee():
    # Valeur inchangee : masque neutre, puis reecriture de la valeur lue.
    with consignes_remises() as (s, sp):
        s.essayer(b"\x16" + mots(SP, 0xFFFF, 0))
        s.essayer(b"\x17" + mots(0, 5, SP, 1) + b"\x02" + mots(sp[0]))


def ecriture_coil():
    with Session() as s:
        s.essayer(b"\x05" + mots(0, 0xFF00))


def ecriture_hors_carte():
    with Session() as s:
        s.essayer(b"\x06" + mots(100, 0))


def rafale_ecritures():
    with Session() as s:
        for _ in range(12):
            s.essayer(b"\x05" + mots(0, 0xFF00))
            time.sleep(0.2)


def balayage_unit():
    with Session() as s:
        for unit in (2, 3, 4):
            s.essayer(b"\x03" + mots(0, 5), unit)


def fonction_de_lecture():
    with Session() as s:
        s.essayer(b"\x02" + mots(0, 4))
        s.essayer(b"\x04" + mots(0, 1))


def identification():
    with Session() as s:
        s.essayer(b"\x2b\x0e\x01\x00")  # FC43 : identification
        s.essayer(b"\x08" + mots(0, 0))  # FC8, sous-fonction 0 : simple echo


def forme_inconnue():
    with Session() as s:
        s.essayer(b"\x03" + mots(0, 2))


def balayage_registres():
    with Session() as s:
        for adresse in range(100, 200, 10):
            s.essayer(b"\x03" + mots(adresse, 10))


def rafale_exceptions():
    with Session() as s:
        for _ in range(6):
            s.essayer(b"\x03" + mots(5000, 1))


def inondation():
    # 60 requetes en 3 s : juste au-dessus du seuil, loin de gener l'automate.
    with Session() as s:
        for _ in range(60):
            s.essayer(b"\x03" + mots(0, 5))
            time.sleep(0.05)


def trame_illisible():
    with Session() as s:
        try:  # la longueur annoncee (200 octets) ne correspond pas au contenu
            s.essayer(b"\x10" + mots(SP, 1) + b"\xc8" + mots(REFERENCE[0]))
        except OSError as e:
            print(f"    {e}")


def acces_api():
    # Ouverture de session TLS seule : aucun identifiant, aucune requete envoyee.
    contexte = ssl.create_default_context()
    contexte.check_hostname = False
    contexte.verify_mode = ssl.CERT_NONE  # certificat autosigne du runtime
    with ouvrir(API) as brut, contexte.wrap_socket(brut) as s:
        print(f"    {s.version()}")


def connexions_coupees():
    for _ in range(6):
        with ouvrir(MODBUS) as s:  # fermeture par RST, comme un scanner de ports
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        time.sleep(0.5)


def sessions_vides():
    for _ in range(14):
        with ouvrir(MODBUS):
            time.sleep(0.2)


# nom : (fonction, detection, notices attendues, etats conn.log attendus)
SCENARIOS = {
    "ecriture-consigne": (ecriture_consigne, "D03a", {"Write_Setpoint"}, {}),
    "consigne-dangereuse": (consigne_dangereuse, "D03b",
                            {"Write_Setpoint", "Unsafe_Setpoint"}, {}),
    "ecriture-deguisee": (ecriture_deguisee, "D10", {"Write_Setpoint"}, {}),
    "ecriture-coil": (ecriture_coil, "D04", {"Write_Cyclic"}, {}),
    "ecriture-hors-carte": (ecriture_hors_carte, "D04b", {"Write_Unmapped"}, {}),
    "rafale-ecritures": (rafale_ecritures, "D04", {"Write_Cyclic", "Write_Burst"}, {}),
    "balayage-unit": (balayage_unit, "D05", {"Invalid_Unit_ID", "Unit_ID_Scan"}, {}),
    "fonction-de-lecture": (fonction_de_lecture, "D07", {"Unexpected_Read_Function"}, {}),
    "identification": (identification, "D09", {"Recon_Function"}, {}),
    "forme-inconnue": (forme_inconnue, "D08", {"Unknown_Read_Signature"}, {}),
    "balayage-registres": (balayage_registres, "D08", {"Out_Of_Map_Read", "Read_Scan"}, {}),
    "rafale-exceptions": (rafale_exceptions, "D08b", {"Out_Of_Map_Read", "Exception_Scan"}, {}),
    "inondation": (inondation, "D11", {"Request_Flood"}, {}),
    "trame-illisible": (trame_illisible, "D15", {"Malformed_Frame"}, {}),
    "acces-api": (acces_api, "D13", {"Engineering_Access_Unknown_Host"}, {}),
    "connexions-coupees": (connexions_coupees, "D12", set(), {"RSTO": 6}),
    "sessions-vides": (sessions_vides, "D12", set(), {"SF": 14}),
}
# D06 accompagne tout trafic Modbus d'ot-test01, au plus une fois toutes les 5 min.
# Verifie sur l'ensemble de l'essai, pas scenario par scenario.
PARTOUT = "Unauthorized_Master"

# Ne peuvent pas venir d'ot-test01.
MANUELS = """
A provoquer a la main, depuis une autre machine :
  Polling_Silence     ot-hmi01 : arreter le service hmi-poller 10 s, puis le relancer
  Polling_Too_Early   ot-hmi01 : lancer un second hmi_poller.py pendant 30 s
  Polling_Too_Slow    ot-hmi01 : lancer hmi_poller.py avec une periode de 1,05 s, 1 min
  Heartbeat_Frozen    OpenPLC Editor : arreter le programme de l'automate
  PLC_Restarted       OpenPLC Editor : relancer ce programme
  Pump_Short_Cycling  OpenPLC Editor : rapprocher sp_bas de sp_haut, puis remettre 300
  Level_Frozen        OpenPLC Editor : forcer sp_bas a 0, attendre l'alarme LL, remettre 300
  Engineering_Access  EWS : ouvrir une session avec OpenPLC Editor"""


# --- Commandes ------------------------------------------------------------------


def lister(_):
    for nom, (_, detection, notices, etats) in SCENARIOS.items():
        attendu = ", ".join(sorted(notices)) or f"conn.log : {etats}"
        print(f"{nom:22}{detection:6}{attendu}")
    print(MANUELS)
    return 0


def confirmer(noms):
    print(f"{len(noms)} scenario(s) vers {CIBLE} : {', '.join(noms)}")
    print("Certains ecrivent dans l'automate. Ne pas lancer pendant une capture de baseline.")
    try:
        return input("Taper « oui » pour lancer : ").strip().lower() == "oui"
    except EOFError:
        return False


def lancer(a):
    global noter
    noms = a.scenarios or list(SCENARIOS)
    if not confirmer(noms):
        print("annule", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))  # laisse les finally s'executer
    try:
        ouvrir(MODBUS).close()
    except OSError as e:
        print(f"erreur : {CIBLE}:{MODBUS} injoignable depuis {SOURCE} ({e}). "
              "Ce script se lance sur ot-test01.", file=sys.stderr)
        return 2

    echecs = 0
    with open(a.journal, "x", encoding="utf-8") as journal:
        def ecrire(**champs):
            journal.write(json.dumps(champs) + "\n")
            journal.flush()

        for n, nom in enumerate(noms):
            # Les fenetres de comptage durent jusqu'a 60 s : sans pause, un scenario
            # ferait franchir le seuil d'un autre.
            time.sleep(a.pause if n else 1)
            fonction, detection, *_ = SCENARIOS[nom]
            print(f"{time.strftime('%H:%M:%S', time.gmtime())}Z  {nom} ({detection})", flush=True)
            ligne = {"scenario": nom, "debut": time.time(), "erreur": None}
            noter = partial(ecrire, scenario=nom)
            try:
                fonction()
            except ConsignesModifiees as e:
                print(f"ARRET : {e}. Lancer : run.py retablir", file=sys.stderr)
                return 3
            except (OSError, Refus) as e:
                echecs += 1
                ligne["erreur"] = str(e)
                print(f"    echec : {e}")
            finally:
                ligne["fin"] = time.time()
                ecrire(**ligne)
    return 1 if echecs else 0


def verifier(a):
    def lire(chemin):
        with open(chemin, encoding="utf-8") as f:
            return [json.loads(ligne) for ligne in f if ligne.strip()]

    essai = [ligne for ligne in lire(a.journal) if "debut" in ligne]
    notices = [(n["ts"], n["note"].removeprefix("OTModbus::")) for n in lire(a.notice)
               if n["note"].startswith("OTModbus::")
               and SOURCE in (n.get("id.orig_h"), n.get("src"))]
    connexions = [(c["ts"], c["conn_state"]) for c in lire(a.conn)
                  if c["id.orig_h"] == SOURCE and c["id.resp_h"] == CIBLE]
    if not essai:
        print("erreur : journal vide", file=sys.stderr)
        return 2

    manques = 0
    for ligne in essai:
        _, detection, attendues, etats = SCENARIOS[ligne["scenario"]]
        debut, fin = ligne["debut"] - a.marge, ligne["fin"] + a.marge
        vues = {n for ts, n in notices if debut <= ts <= fin} - {PARTOUT}
        ouvertes = Counter(e for ts, e in connexions if debut <= ts <= fin)
        absentes = [*sorted(attendues - vues),
                    *(f"{n} connexions {e} (vu {ouvertes[e]})" for e, n in etats.items()
                      if ouvertes[e] < n)]
        imprevues = sorted(vues - attendues)
        bon = not absentes and not imprevues and not ligne["erreur"]
        manques += not bon
        print(f"{'OK   ' if bon else 'ECART'} {ligne['scenario']:22}{detection:6}"
              f"{', '.join(sorted(vues)) or dict(ouvertes)}")
        for titre, valeurs in (("absent", absentes), ("imprevu", imprevues),
                               ("erreur", [ligne["erreur"]] if ligne["erreur"] else [])):
            if valeurs:
                print(f"      {titre} : {', '.join(valeurs)}")

    debut, fin = essai[0]["debut"] - a.marge, essai[-1]["fin"] + a.marge
    if not any(n == PARTOUT and debut <= ts <= fin for ts, n in notices):
        manques += 1
        print(f"ECART {PARTOUT} jamais vu pendant l'essai (D06)")
    print(f"{len(essai)} scenarios, {manques} ecart(s) avec l'attendu")
    return 1 if manques else 0


def retablir(_):
    remettre(REFERENCE)
    print(f"consignes relues : {REFERENCE}")
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sous = p.add_subparsers(required=True, metavar="commande")
    sous.add_parser("lister").set_defaults(f=lister)
    s = sous.add_parser("lancer")
    s.add_argument("scenarios", nargs="*", metavar="scenario", help="tous par defaut")
    s.add_argument("--journal", type=Path, required=True, help="fichier a creer (JSONL)")
    s.add_argument("--pause", type=float, default=65, help="secondes entre deux scenarios")
    s.set_defaults(f=lancer)
    s = sous.add_parser("verifier")
    s.add_argument("journal", type=Path)
    s.add_argument("notice", type=Path, help="notice.log de Zeek, en JSON")
    s.add_argument("conn", type=Path, help="conn.log de Zeek, en JSON")
    s.add_argument("--marge", type=float, default=1.0, help="ecart d'horloge tolere, en s")
    s.set_defaults(f=verifier)
    sous.add_parser("retablir").set_defaults(f=retablir)
    a = p.parse_args()

    inconnus = set(getattr(a, "scenarios", [])) - set(SCENARIOS)
    if inconnus:
        p.error(f"scenario inconnu : {', '.join(sorted(inconnus))}")
    try:
        return a.f(a)
    except ConsignesModifiees as e:
        print(f"erreur : {e}", file=sys.stderr)
        return 3
    except FileExistsError:
        print(f"erreur : {a.journal} existe deja", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
