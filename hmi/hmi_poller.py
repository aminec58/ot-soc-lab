#!/usr/bin/env python3
"""HMI de reference du lab OT-SOC : maitre Modbus/TCP legitime.

Genere le trafic de reference (baseline) que la sonde Zeek apprendra :
lecture seule, periode fixe, une seule session TCP persistante.
Aucune ecriture (FC5/6/15/16) n'est jamais emise.

  Classe rapide (1 s)  : FC1 coils 0-3   + FC3 HR 0-4      (etats, mesures)
  Classe lente (10 s)  : FC3 HR 1024-1027                  (consignes)
"""
import argparse
import csv
import logging
import signal
import time
from datetime import datetime, timezone

from pymodbus.client import ModbusTcpClient
from pymodbus.exceptions import ModbusException

HR_CONSIGNES = 1024  # %MW0 dans le mapping OpenPLC
CHAMPS = ["ts_utc", "niveau_pct", "pompe", "vanne", "alarme_hh", "alarme_ll",
          "debit_sortie", "nb_demarrages", "etat", "heartbeat",
          "sp_bas", "sp_haut", "sp_tb", "sp_th", "rtt_ms"]

log = logging.getLogger("hmi")
actif = True


def arret(*_):
    global actif
    actif = False


def s16(regs):
    """Registres 16 bits non signes -> INT IEC signes."""
    return [r - 0x10000 if r > 0x7FFF else r for r in regs]


def lire(client, fc, adresse, nombre, unit):
    if fc == 1:
        rr = client.read_coils(adresse, count=nombre, device_id=unit)
    else:
        rr = client.read_holding_registers(adresse, count=nombre, device_id=unit)
    if rr.isError():
        raise ModbusException(f"FC{fc} @{adresse} : reponse d'exception {rr}")
    return [int(b) for b in rr.bits[:nombre]] if fc == 1 else s16(rr.registers)


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--plc", default="10.50.10.10", help="IP de l'automate")
    p.add_argument("--port", type=int, default=502)
    p.add_argument("--unit", type=int, default=1, help="unit ID Modbus")
    p.add_argument("--periode", type=float, default=1.0, help="classe rapide, en s")
    p.add_argument("--lent", type=int, default=10, help="classe lente = 1 cycle sur N")
    p.add_argument("--csv", help="journal CSV des valeurs lues (verite terrain)")
    p.add_argument("--cycles", type=int, default=0, help="nombre de cycles, 0 = infini")
    p.add_argument("-v", "--verbose", action="store_true", help="une ligne par cycle")
    a = p.parse_args()

    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    signal.signal(signal.SIGINT, arret)
    signal.signal(signal.SIGTERM, arret)

    client = ModbusTcpClient(a.plc, port=a.port, timeout=2, retries=0)
    fcsv = open(a.csv, "a", newline="") if a.csv else None
    ecrivain = csv.writer(fcsv) if fcsv else None
    if fcsv and fcsv.tell() == 0:
        ecrivain.writerow(CHAMPS)

    consignes, precedent = [None] * 4, None
    n, attente = 0, 1
    echeance = time.monotonic()

    while actif and (a.cycles == 0 or n < a.cycles):
        if not client.connected:
            if not client.connect():
                log.warning("automate %s:%d injoignable, nouvel essai dans %d s",
                            a.plc, a.port, attente)
                time.sleep(attente)
                attente = min(attente * 2, 30)
                echeance = time.monotonic()
                continue
            log.info("session Modbus/TCP ouverte vers %s:%d (unit %d)", a.plc, a.port, a.unit)

        t0 = time.monotonic()
        try:
            etats = lire(client, 1, 0, 4, a.unit)
            mesures = lire(client, 3, 0, 5, a.unit)
            if n % a.lent == 0:
                consignes = lire(client, 3, HR_CONSIGNES, 4, a.unit)
        except ModbusException as e:
            log.error("echec de lecture : %s -> reconnexion dans %d s", e, attente)
            client.close()
            time.sleep(attente)
            attente = min(attente * 2, 30)
            echeance = time.monotonic()
            continue
        rtt_ms = round((time.monotonic() - t0) * 1000, 1)
        attente = 1

        niveau = mesures[0] / 10
        ligne = (f"niveau={niveau:5.1f}% pompe={etats[0]} vanne={etats[1]} "
                 f"HH={etats[2]} LL={etats[3]} etat={mesures[3]} hb={mesures[4]} "
                 f"sp={'/'.join(map(str, consignes))} rtt={rtt_ms}ms")
        if etats + mesures[3:4] != precedent:
            log.info("changement d'etat : %s", ligne)
            precedent = etats + mesures[3:4]
        else:
            log.debug(ligne)
        if ecrivain:
            ecrivain.writerow([datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                               niveau, *etats, *mesures[1:], *consignes, rtt_ms])
            fcsv.flush()

        n += 1
        echeance += a.periode
        reste = echeance - time.monotonic()
        if reste > 0:
            time.sleep(reste)
        else:
            echeance = time.monotonic()  # en retard : on se recale, pas de rafale

    client.close()
    if fcsv:
        fcsv.close()
    log.info("arret propre apres %d cycles", n)


if __name__ == "__main__":
    main()
