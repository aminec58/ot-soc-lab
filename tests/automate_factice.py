#!/usr/bin/env python3
"""Automate factice : repond en Modbus/TCP selon docs/carte-modbus.md.

Sert aux tests, sans materiel. Ce n'est pas OpenPLC : sa facon de refuser une
fonction ou une trame reste une hypothese, a verifier sur ot-plc01.

  python3 tests/automate_factice.py 10.50.10.10 502
"""
import socketserver
import struct
import sys
import threading
import time

CONSIGNES = (300, 800, 100, 950)


class Echange(socketserver.BaseRequestHandler):
    def recevoir(self, n):
        donnees = b""
        while len(donnees) < n:
            bloc = self.request.recv(n - len(donnees))
            if not bloc:
                raise ConnectionError
            donnees += bloc
        return donnees

    def handle(self):
        try:
            while True:
                tid, _, longueur, unit = struct.unpack(">HHHB", self.recevoir(7))
                pdu = self.recevoir(longueur - 1)
                r = self.server.repondre(unit, pdu)
                self.request.sendall(struct.pack(">HHHB", tid, 0, len(r) + 1, unit) + r)
        except ConnectionError:
            pass


class Automate(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, adresse=("127.0.0.1", 0)):
        super().__init__(adresse, Echange)
        self.debut = time.monotonic()
        self.hr = [0] * 1024 + list(CONSIGNES)
        self.niveau, self.pompe, self.demarrages, self.secondes = 50.0, False, 0, 0
        self.verrou = threading.Lock()

    def avancer(self):
        """Cuve de plc/station_pompage.st, calculee une fois par seconde, sans alarmes."""
        vie = int(time.monotonic() - self.debut)
        with self.verrou:
            while self.secondes < vie:
                demande = 0.9 if self.secondes // 60 % 2 else 0.4
                self.niveau += (1.2 if self.pompe else 0) - demande
                self.niveau = min(max(self.niveau, 0.0), 100.0)
                avant = self.pompe
                if self.niveau * 10 <= self.hr[1024]:
                    self.pompe = True
                elif self.niveau * 10 >= self.hr[1025]:
                    self.pompe = False
                self.demarrages += self.pompe and not avant
                self.hr[1] = round(demande * 10)
                self.secondes += 1
            self.hr[0] = round(self.niveau * 10)
            self.hr[2:5] = [self.demarrages, 1 if self.pompe else 2, vie % 10000]

    def repondre(self, unit, pdu):
        # Coils et mesures sont reecrits a chaque cycle : une ecriture n'y dure pas.
        self.avancer()
        fc = pdu[0]
        if unit != 1:
            return bytes([fc | 0x80, 0x0B])
        if fc not in (1, 3, 5, 6, 16):
            return bytes([fc | 0x80, 0x01])
        adresse, valeur = struct.unpack(">HH", pdu[1:5])
        if adresse + (valeur if fc in (1, 3, 16) else 1) > (8 if fc in (1, 5) else len(self.hr)):
            return bytes([fc | 0x80, 0x02])
        if fc == 1:
            return bytes([1, 1, 2 | self.pompe])
        if fc == 3:
            return struct.pack(f">BB{valeur}H", 3, 2 * valeur,
                               *self.hr[adresse:adresse + valeur])
        if fc == 6:
            self.hr[adresse] = valeur
        if fc == 16:
            if len(pdu) != 6 + 2 * valeur or pdu[5] != 2 * valeur:
                return b"\x90\x03"
            self.hr[adresse:adresse + valeur] = struct.unpack(f">{valeur}H", pdu[6:])
        return pdu[:5]


if __name__ == "__main__":
    with Automate((sys.argv[1], int(sys.argv[2]))) as automate:
        automate.serve_forever()
