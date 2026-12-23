#!/usr/bin/env python3
"""Compare une capture Modbus/TCP a la baseline du lab (docs/baseline.md).

  python3 scripts/check_baseline.py baseline-*.pcap --duree-min 24

Bibliotheque standard seulement : les VMs de la cellule OT n'ont pas Internet.
Accepte les fichiers pcap de tcpdump, un seul ou une serie issue de la rotation.
Lecture seule : aucun paquet n'est emis.

Code retour : 0 conforme, 1 ecart a la baseline, 2 capture illisible.
"""
import argparse
import socket
import struct
import sys
from array import array
from collections import Counter
from datetime import datetime, timezone
from math import ceil
from statistics import fmean, median, pstdev

MAITRE = "10.50.10.20"
AUTOMATE = "10.50.10.10"
PORT = 502

# (unit, FC, adresse, quantite) -> periode attendue en secondes
SIGNATURES = {(1, 1, 0, 4): 1.0, (1, 3, 0, 5): 1.0, (1, 3, 1024, 4): 10.0}
ECRITURES = {5, 6, 15, 16, 21, 22, 23}
# FC dont la requete commence par une adresse et une quantite.
FC_ADRESSE_QUANTITE = {1, 2, 3, 4, 15, 16}

TOLERANCE_MOYENNE = 0.01  # ecart relatif accepte sur la periode moyenne
RUPTURE = 0.5  # un intervalle s'ecarte de plus de 50 % de la periode
MAX_HORS_ORDRE = 32  # segments en attente avant de conclure a une perte

FIN, SYN, ACK = 0x01, 0x02, 0x10


class CaptureIllisible(Exception):
    pass


def lire_pcap(chemin):
    """Produit (horodatage, type de lien, octets captures)."""
    with open(chemin, "rb") as f:
        entete = f.read(24)
        magie = entete[:4]
        formats = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
                   b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if magie == b"\x0a\x0d\x0d\x0a":
            raise CaptureIllisible(f"{chemin} : format pcapng, convertir avec "
                                   "« tshark -r entree -F pcap -w sortie »")
        if len(entete) < 24 or magie not in formats:
            raise CaptureIllisible(f"{chemin} : ce n'est pas un fichier pcap")
        boutisme, diviseur = formats[magie]
        lien = struct.unpack(boutisme + "I", entete[20:24])[0] & 0xFFFF
        if lien not in (1, 113, 276):
            raise CaptureIllisible(f"{chemin} : type de lien {lien} non gere")
        while bloc := f.read(16):
            if len(bloc) < 16:
                raise CaptureIllisible(f"{chemin} : fichier coupe")
            sec, frac, pris, _ = struct.unpack(boutisme + "IIII", bloc)
            octets = f.read(pris)
            if len(octets) < pris:
                raise CaptureIllisible(f"{chemin} : fichier coupe")
            yield sec + frac / diviseur, lien, octets


def premier_horodatage(chemin):
    return next((p[0] for p in lire_pcap(chemin)), float("inf"))


def extraire_tcp(lien, trame):
    """Renvoie (src, sport, dst, dport, seq, drapeaux, donnees, tronque) ou None."""
    debut, pos_type = {1: (14, 12), 113: (16, 14), 276: (20, 0)}[lien]
    if len(trame) < debut + 20 or trame[pos_type:pos_type + 2] != b"\x08\x00":
        return None
    ip = trame[debut:]
    taille_ip = (ip[0] & 0x0F) * 4
    total, fragment = struct.unpack_from(">H2xH", ip, 2)
    if ip[9] != 6 or fragment & 0x3FFF or len(ip) < taille_ip + 20:
        return None
    sport, dport, seq = struct.unpack_from(">HHI", ip, taille_ip)
    taille_tcp = (ip[taille_ip + 12] >> 4) * 4
    drapeaux = ip[taille_ip + 13]
    donnees = ip[taille_ip + taille_tcp:total]
    tronque = len(ip) < total
    return (socket.inet_ntoa(ip[12:16]), sport, socket.inet_ntoa(ip[16:20]), dport,
            seq, drapeaux, donnees, tronque)


class Flux:
    """Reassemble un sens d'une session TCP et le decoupe en trames Modbus."""

    def __init__(self, bilan):
        self.bilan = bilan
        self.attendu = None
        self.tampon = b""
        self.en_attente = {}

    def ajouter(self, seq, donnees):
        if self.attendu is None:
            self.attendu = seq
        avance = (seq - self.attendu + 2**31) % 2**32 - 2**31
        if avance < 0:
            self.bilan.retransmissions += 1
            donnees = donnees[-avance:]
            seq = self.attendu
        if not donnees:
            return
        self.en_attente[seq] = donnees
        if avance > 0 and len(self.en_attente) > MAX_HORS_ORDRE:
            self.sauter_le_trou()
        self.vider_attente()

    def sauter_le_trou(self):
        """Des octets manquent dans la capture : on repart apres le trou."""
        self.bilan.trous += 1
        self.tampon = b""
        self.attendu = min(self.en_attente,
                           key=lambda s: (s - self.attendu) % 2**32)

    def vider_attente(self):
        while (donnees := self.en_attente.pop(self.attendu, None)) is not None:
            self.tampon += donnees
            self.attendu = (self.attendu + len(donnees)) % 2**32

    def trames(self):
        """Produit (transaction, unit, pdu) pour chaque trame complete."""
        while len(self.tampon) >= 8:
            transaction, protocole, longueur, unit = struct.unpack_from(">HHHB", self.tampon)
            if protocole != 0 or not 2 <= longueur <= 254:
                self.bilan.illisibles += 1
                self.tampon = b""
                return
            if len(self.tampon) < 6 + longueur:
                return
            pdu = self.tampon[7:6 + longueur]
            self.tampon = self.tampon[6 + longueur:]
            yield transaction, unit, pdu


class Session:
    def __init__(self, bilan, seq_syn=None):
        self.seq_syn = seq_syn
        self.requetes = Flux(bilan)
        self.reponses = Flux(bilan)
        self.sans_reponse = {}


class Bilan:
    def __init__(self):
        self.debut = self.fin = None
        self.paquets = self.ignores = self.tronques = 0
        self.retransmissions = self.trous = self.illisibles = 0
        self.nb_sessions = self.nb_requetes = self.nb_reponses = 0
        self.nb_perdues = self.reponses_orphelines = 0
        self.maitres, self.automates = Counter(), Counter()
        self.signatures, self.ecritures, self.exceptions = Counter(), Counter(), Counter()
        self.derniere, self.intervalles, self.ruptures = {}, {}, {}
        self.latences = array("d")
        self.sessions = {}

    def paquet(self, ts, lien, trame):
        self.paquets += 1
        tcp = extraire_tcp(lien, trame)
        if tcp is None or PORT not in (tcp[1], tcp[3]):
            self.ignores += 1
            return
        src, sport, dst, dport, seq, drapeaux, donnees, tronque = tcp
        self.debut = ts if self.debut is None else min(self.debut, ts)
        self.fin = ts if self.fin is None else max(self.fin, ts)
        self.tronques += tronque
        montant = dport == PORT
        cle = (src, sport, dst) if montant else (dst, dport, src)
        if montant:
            # Compte aussi les tentatives de connexion restees sans suite.
            self.maitres[src] += 1
            self.automates[dst] += 1
        session = self.sessions.get(cle)
        nouvelle = montant and drapeaux & SYN and not drapeaux & ACK
        if session is None or (nouvelle and session.seq_syn != seq):
            if session is not None:
                self.nb_perdues += len(session.sans_reponse)
            session = self.sessions[cle] = Session(self, seq if nouvelle else None)
            self.nb_sessions += 1
        if drapeaux & SYN:
            # Le SYN occupe un numero : les donnees commencent au suivant.
            (session.requetes if montant else session.reponses).attendu = (seq + 1) % 2**32
        if not donnees:
            return
        flux = session.requetes if montant else session.reponses
        flux.ajouter(seq, donnees)
        for transaction, unit, pdu in flux.trames():
            if montant:
                self.requete(session, ts, transaction, unit, pdu)
            else:
                self.reponse(session, ts, transaction, unit, pdu)

    def requete(self, session, ts, transaction, unit, pdu):
        self.nb_requetes += 1
        fc = pdu[0]
        adresse = quantite = None
        if fc in FC_ADRESSE_QUANTITE and len(pdu) >= 5:
            adresse, quantite = struct.unpack_from(">HH", pdu, 1)
        elif fc in (5, 6, 22) and len(pdu) >= 3:
            adresse, quantite = struct.unpack_from(">H", pdu, 1)[0], 1
        signature = (unit, fc, adresse, quantite)
        self.signatures[signature] += 1
        if fc in ECRITURES:
            self.ecritures[signature] += 1
        if signature in self.derniere:
            ecart = ts - self.derniere[signature]
            self.intervalles.setdefault(signature, array("d")).append(ecart)
            periode = SIGNATURES.get(signature)
            if periode and abs(ecart - periode) > RUPTURE * periode:
                self.ruptures.setdefault(signature, []).append((ts, ecart))
        self.derniere[signature] = ts
        if transaction in session.sans_reponse:
            self.nb_perdues += 1
        session.sans_reponse[transaction] = ts

    def reponse(self, session, ts, transaction, unit, pdu):
        self.nb_reponses += 1
        if pdu[0] & 0x80:
            code = pdu[1] if len(pdu) > 1 else None
            self.exceptions[(unit, pdu[0] & 0x7F, code)] += 1
        envoi = session.sans_reponse.pop(transaction, None)
        if envoi is None:
            self.reponses_orphelines += 1
        else:
            self.latences.append(ts - envoi)

    def terminer(self):
        for session in self.sessions.values():
            for flux in (session.requetes, session.reponses):
                self.trous += bool(flux.en_attente)
            # La capture peut s'arreter entre une requete et sa reponse.
            self.nb_perdues += sum(1 for ts in session.sans_reponse.values()
                                   if self.fin - ts > 2.0)


def percentile(tries, p):
    """Plus petite valeur couvrant p % des mesures (rang le plus proche)."""
    # round() : 99.9 / 100 * 1000 vaut 999.0000000000001 en virgule flottante.
    return tries[max(0, ceil(round(p / 100 * len(tries), 6)) - 1)]


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def nom_signature(s):
    unit, fc, adresse, quantite = s
    return f"unit {unit}, FC{fc}, adresse {adresse}, quantite {quantite}"


def ecarts(b, maitre, automate, duree_min):
    """Liste les ecarts a la baseline. Vide = capture conforme."""
    liste = []
    for s in SIGNATURES:
        if s not in b.signatures:
            liste.append(f"signature attendue absente : {nom_signature(s)}")
    for s, n in b.signatures.items():
        if s not in SIGNATURES:
            liste.append(f"signature hors baseline : {nom_signature(s)} ({n} requetes)")
    if b.ecritures:
        liste.append(f"{sum(b.ecritures.values())} ecritures : station en lecture seule")
    for (unit, fc, code), n in b.exceptions.items():
        nom = "code absent" if code is None else f"0x{code:02X}"
        liste.append(f"{n} exceptions {nom} (unit {unit}, FC{fc})")
    for ip, n in b.maitres.items():
        if ip != maitre:
            liste.append(f"maitre non autorise : {ip} ({n} paquets vers {PORT}/tcp)")
    for ip in b.automates:
        if ip != automate:
            liste.append(f"automate inattendu : {ip}")
    if b.nb_sessions != 1:
        liste.append(f"{b.nb_sessions} sessions TCP au lieu d'une seule")
    for s, periode in SIGNATURES.items():
        valeurs = b.intervalles.get(s)
        if not valeurs:
            if s in b.signatures:
                liste.append(f"periode non mesurable, une seule requete : {nom_signature(s)}")
            continue
        moyenne = fmean(valeurs)
        if abs(moyenne - periode) > TOLERANCE_MOYENNE * periode:
            liste.append(f"periode moyenne {moyenne:.4f} s au lieu de {periode:g} s : "
                         f"{nom_signature(s)}")
        if ruptures := b.ruptures.get(s):
            ts, ecart = max(ruptures, key=lambda r: abs(r[1] - periode))
            liste.append(f"{len(ruptures)} ruptures de periodicite, la pire de {ecart:.3f} s "
                         f"a {utc(ts)} UTC : {nom_signature(s)}")
    for n, texte in ((b.nb_perdues, "requetes sans reponse"),
                     (b.reponses_orphelines, "reponses sans requete"),
                     (b.trous, "trous dans la capture (paquets perdus)"),
                     (b.tronques, "paquets tronques (relancer tcpdump avec -s 0)"),
                     (b.illisibles, "trames Modbus illisibles")):
        if n:
            liste.append(f"{n} {texte}")
    heures = (b.fin - b.debut) / 3600
    if heures < duree_min:
        liste.append(f"duree de {heures:.2f} h, {duree_min:g} h demandees")
    return liste


def afficher(b, liste):
    print(f"Periode  : {utc(b.debut)} -> {utc(b.fin)} UTC ({(b.fin - b.debut) / 3600:.2f} h)")
    print(f"Paquets  : {b.paquets} lus, {b.ignores} hors Modbus/TCP, "
          f"{b.retransmissions} retransmissions")
    print(f"Modbus   : {b.nb_requetes} requetes, {b.nb_reponses} reponses, "
          f"{b.nb_sessions} session(s) TCP")
    print(f"Maitres  : {', '.join(b.maitres) or 'aucun'}")
    print(f"Ecritures : {sum(b.ecritures.values())}, exceptions : {sum(b.exceptions.values())}")
    if b.latences:
        print(f"Reponse  : mediane {median(b.latences) * 1000:.2f} ms, "
              f"maximum {max(b.latences) * 1000:.2f} ms")
    print("\n| Unit | FC | Adresse | Quantité | Requêtes | Moyenne (s) | Écart-type (ms) "
          "| Min (s) | Max (s) | p99 (s) | p99,9 (s) |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for s, n in sorted(b.signatures.items(), key=lambda e: -e[1]):
        colonnes = ["-" if v is None else str(v) for v in s] + [str(n)]
        if valeurs := b.intervalles.get(s):
            tries = sorted(valeurs)
            colonnes += [f"{fmean(tries):.4f}", f"{pstdev(tries) * 1000:.2f}",
                         *(f"{v:.4f}" for v in (tries[0], tries[-1], percentile(tries, 99),
                                                percentile(tries, 99.9)))]
        else:
            colonnes += ["-"] * 6
        print("| " + " | ".join(colonnes) + " |")
    print()
    if liste:
        print(f"NON CONFORME : {len(liste)} ecart(s)")
        for e in liste:
            print(f"  - {e}")
    else:
        print("CONFORME a la baseline")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("pcap", nargs="+", help="fichiers pcap, dans n'importe quel ordre")
    p.add_argument("--maitre", default=MAITRE, help="IP du seul maitre autorise")
    p.add_argument("--automate", default=AUTOMATE, help="IP de l'automate")
    p.add_argument("--duree-min", type=float, default=0, metavar="H",
                   help="duree minimale exigee, en heures")
    a = p.parse_args(argv)

    b = Bilan()
    try:
        for chemin in sorted(a.pcap, key=premier_horodatage):
            for ts, lien, trame in lire_pcap(chemin):
                b.paquet(ts, lien, trame)
    except (OSError, CaptureIllisible) as e:
        print(f"erreur : {e}", file=sys.stderr)
        return 2
    if b.debut is None:
        print("erreur : aucun paquet Modbus/TCP dans la capture", file=sys.stderr)
        return 2
    b.terminer()
    liste = ecarts(b, a.maitre, a.automate, a.duree_min)
    afficher(b, liste)
    return 1 if liste else 0


if __name__ == "__main__":
    sys.exit(main())
