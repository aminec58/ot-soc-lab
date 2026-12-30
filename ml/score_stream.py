#!/usr/bin/env python3
"""Note le trafic Modbus en continu, avec la reference simple de entrainer.py.

  score_stream.py profil-normal.json /opt/zeek/logs/current/modbus_detailed.log \\
      --sortie score.log --etat etat.json
  score_stream.py profil-normal.json modbus_detailed.log --rejeu --sortie score.log

Python seul, sans numpy : la sonde n'a que 1 Go de memoire et pas d'Internet. Le programme
lit le journal de Zeek, il ne parle ni a Zeek ni a l'automate.

Trois sortes de lignes JSON dans la sortie :
  anomalie : le trafic sort de l'habitude. Une ligne au debut, puis une toutes les 5 min
             tant que cela dure, avec les 3 variables les plus atypiques.
  score    : une par minute, le plus haut score. Sans elle, un programme arrete
             ressemblerait a un trafic normal. Il peut depasser le seuil sans anomalie :
             un retard isole n'est pas signale (voir RYTHME).
  reprise  : la sonde etait en pause ou eteinte. Personne n'ecoutait : ce temps n'est pas
             note, sinon il ressemblerait a une IHM muette.

--rejeu : juge des journaux complets d'un coup ; l'heure des requetes sert d'horloge.
"""
import argparse
import json
import math
import os
import signal
import sys
import time
from pathlib import Path

from fenetres import DUREE, PAS, VARIABLES, lire, variables

MARGE = 3.0        # Zeek ecrit une requete quand la reponse arrive, puis vide son tampon
RAPPEL = 300.0
RESUME = 60.0
REPRISE_MAX = 3600.0  # au-dela, le journal a tourne : ce qui manque n'est plus lisible ici
SAUT = 30.0  # un tour de boucle dure 1 s : au-dela, la machine elle-meme etait arretee
AUTOMATE = "10.50.10.10"
# Un retard isole de l'IHM, ou un paquet horodate trop tard, touche au plus DUREE / PAS
# fenetres de suite. Le rythme seul ne compte donc qu'au-dela : il a vraiment change.
RYTHME = {"fc1_intervalle_max", "fc1_intervalle_min", "fc1_ecart_type"}
FENETRES_PAR_INTERVALLE = int(DUREE / PAS)


class Suivi:
    """Lit un journal qui grandit, et passe au suivant quand Zeek le renouvelle."""

    def __init__(self, chemin):
        self.chemin, self.f, self.reste = Path(chemin), None, ""

    def _vider(self):
        self.reste += self.f.read()
        *lignes, self.reste = self.reste.split("\n")  # la derniere peut etre a moitie ecrite
        return lignes

    def lignes(self):
        lues = self._vider() if self.f else []
        try:
            actuel = self.chemin.stat()
        except FileNotFoundError:  # entre deux journaux, ou Zeek arrete
            return lues
        if self.f:
            if os.path.samestat(os.fstat(self.f.fileno()), actuel):
                return lues
            lues += self._vider()  # ecrit entre la lecture et le renouvellement
            self.f.close()
            self.f = None
        try:
            self.f, self.reste = open(self.chemin, encoding="utf-8", errors="replace"), ""  # noqa: SIM115
        except FileNotFoundError:
            return lues
        return lues + self._vider()


class Noteur:
    def __init__(self, profil, ecrire, automate=AUTOMATE, prochaine=None):
        if list(profil["reference"]) != list(VARIABLES):
            raise ValueError("le profil ne decrit pas les variables de fenetres.py")
        self.profil, self.seuil = profil["reference"], profil["seuil"]
        self.ecrire, self.automate, self.prochaine = ecrire, automate, prochaine
        self.evenements = {}
        self.anormal, self.dernier_rappel = False, -math.inf
        self.minute, self.resume, self.signalees = None, [], 0
        self.suite = 0  # fenetres de suite au-dessus du seuil
        self.dernier_tour = None

    ETAT = ("prochaine", "anormal", "dernier_rappel", "minute", "resume", "signalees", "suite")

    def etat(self):
        return {nom: getattr(self, nom) for nom in self.ETAT}

    def reprendre(self, etat):
        for nom in self.ETAT:
            setattr(self, nom, etat[nom])

    def ajouter(self, e):
        """Une requete recopiee par ICSNPP n'est gardee qu'une fois, comme dans lire()."""
        if e.get("id.resp_h") != self.automate:
            return
        if self.prochaine is None:
            self.prochaine = math.ceil(e["ts"] / PAS) * PAS
        if e["ts"] < self.prochaine:
            return
        cle = e["uid"], e.get("tid"), e["ts"]
        if e.get("matched") or cle not in self.evenements:
            self.evenements[cle] = e

    def avancer(self, maintenant):
        """Note toutes les fenetres closes a cette heure."""
        while self.prochaine is not None and self.prochaine + DUREE + MARGE <= maintenant:
            debut = self.prochaine
            contenu = sorted((e for e in self.evenements.values()
                              if debut <= e["ts"] < debut + DUREE), key=lambda e: e["ts"])
            self.noter(debut, variables(contenu))
            self.prochaine = debut + PAS
            self.evenements = {c: e for c, e in self.evenements.items()
                               if e["ts"] >= self.prochaine}

    def tour(self, maintenant):
        """Un tour de la boucle en continu. Si l'IHM se tait, l'horloge avance seconde par
        seconde ; si la sonde est mise en pause, elle fait un saut."""
        if self.dernier_tour is not None and maintenant - self.dernier_tour > SAUT:
            self.sauter(maintenant)
        self.avancer(maintenant)
        self.dernier_tour = maintenant

    def sauter(self, maintenant):
        # Au demarrage, seule la derniere fenetre notee dit quand le programme s'est arrete.
        perdu = maintenant - (self.dernier_tour or self.prochaine + DUREE)
        self.prochaine = math.ceil(maintenant / PAS) * PAS
        self.evenements = {c: e for c, e in self.evenements.items() if e["ts"] >= self.prochaine}
        self.anormal, self.suite = False, 0
        self.minute, self.resume, self.signalees = None, [], 0
        self.ecrire({"ts": maintenant, "type": "reprise", "automate": self.automate,
                     "duree_s": round(perdu), "message":
                     f"Sonde arretee environ {round(perdu / 60)} min : trafic non note"})

    def noter(self, debut, valeurs):
        fin = debut + DUREE
        ecarts = {v: abs(valeurs[v] - p["moyenne"]) / p["ecart"] for v, p in self.profil.items()}
        score = max(ecarts.values())
        atypiques = [v for v in ecarts if ecarts[v] > self.seuil]
        self.suite = self.suite + 1 if atypiques else 0
        signaler = bool(set(atypiques) - RYTHME) or self.suite > FENETRES_PAR_INTERVALLE
        if signaler and (not self.anormal or fin - self.dernier_rappel >= RAPPEL):
            # Une ecriture passe devant : c'est la seule variable qui touche au procede.
            pires = sorted(atypiques, key=lambda v: (v != "ecritures", -ecarts[v]))[:3]
            causes = [{"nom": v, "valeur": round(valeurs[v], 3),
                       "normal": round(self.profil[v]["moyenne"], 3),
                       "ecart": round(ecarts[v], 1), "sens": VARIABLES[v]} for v in pires]
            detail = ", ".join(f"{c['nom']} {c['valeur']:g} (normal {c['normal']:g})"
                               for c in causes)
            self.sortir("anomalie", fin, score, variables=causes, rappel=self.anormal,
                        message=f"Trafic inhabituel vers {self.automate} : {detail}")
            self.dernier_rappel = fin
        self.anormal = signaler

        minute = fin // RESUME
        if self.minute not in (None, minute):
            self.sortir("score", (self.minute + 1) * RESUME, max(self.resume),
                        fenetres=len(self.resume),
                        anormales=self.signalees)
            self.resume, self.signalees = [], 0
        self.minute = minute
        self.resume.append(score)
        self.signalees += signaler

    def sortir(self, genre, ts, score, **champs):
        self.ecrire({"ts": ts, "type": genre, "automate": self.automate,
                     "score": round(score, 2), "seuil": round(self.seuil, 2), **champs})


def decoder(lignes):
    for ligne in lignes:
        try:
            e = json.loads(ligne)
            if "ts" in e and "uid" in e:
                yield e
        except (ValueError, TypeError):
            continue


def demarrage_machine():
    with open("/proc/uptime") as f:
        return time.time() - float(f.read().split()[0])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("profil", type=Path, help="fichier JSON ecrit par entrainer.py -o")
    p.add_argument("journaux", nargs="+", type=Path)
    p.add_argument("--sortie", type=Path, required=True)
    p.add_argument("--etat", type=Path, help="ou en est le programme, relu au demarrage")
    p.add_argument("--automate", default=AUTOMATE)
    p.add_argument("--rejeu", action="store_true")
    a = p.parse_args(argv)
    if not a.rejeu and len(a.journaux) != 1:
        p.error("un seul journal en continu")

    def ecrire(ligne):  # rouvert a chaque fois : logrotate peut deplacer le fichier
        with open(a.sortie, "a", encoding="utf-8") as f:
            f.write(json.dumps(ligne, ensure_ascii=False) + "\n")

    profil = json.loads(a.profil.read_text())
    if a.rejeu:
        noteur = Noteur(profil, ecrire, a.automate)
        for e in lire(a.journaux):
            noteur.avancer(e["ts"])
            noteur.ajouter(e)
        return 0

    maintenant = time.time()
    noteur = Noteur(profil, ecrire, a.automate, math.ceil(maintenant / PAS) * PAS)
    if a.etat and a.etat.exists():
        try:
            etat = json.loads(a.etat.read_text())
            if etat["prochaine"] <= maintenant:
                noteur.reprendre(etat)
                if etat["prochaine"] < max(maintenant - REPRISE_MAX, demarrage_machine()):
                    noteur.sauter(maintenant)
        except (ValueError, KeyError, TypeError):
            print("etat illisible, ignore", flush=True)
    print(f"premiere fenetre a {time.strftime('%T', time.localtime(noteur.prochaine))}",
          flush=True)

    continuer = True

    def arreter(*_):
        nonlocal continuer
        continuer = False
    signal.signal(signal.SIGTERM, arreter)
    signal.signal(signal.SIGINT, arreter)

    suivi = Suivi(a.journaux[0])
    while continuer:
        for e in decoder(suivi.lignes()):
            noteur.ajouter(e)
        avant = noteur.prochaine
        noteur.tour(time.time())
        if a.etat and noteur.prochaine != avant:
            temporaire = a.etat.with_suffix(".tmp")
            temporaire.write_text(json.dumps(noteur.etat()) + "\n")
            temporaire.replace(a.etat)
        time.sleep(1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
