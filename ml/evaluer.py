#!/usr/bin/env python3
"""Compare les regles Zeek et les deux detecteurs du jalon 4 sur un meme essai.

  python3 ml/evaluer.py modele.joblib essai/modbus_detailed.log essai.jsonl essai/notice.log

Le modele et ses seuils sont lus tels quels : rien n'est regle ici.

Delai : entre la premiere requete du scenario et l'alerte. Une regle juge chaque requete ;
un detecteur attend la fin d'une fenetre de 20 s, calculee toutes les 5 s.

Seconde partie : des ecarts qu'aucune regle ne vise. Ils sont fabriques en deformant le
trafic reel de l'IHM pendant l'essai, sans rejouer quoi que ce soit sur le lab.
"""
import argparse
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from entrainer import Foret, Reference
from fenetres import DUREE, SOURCE_TEST, VARIABLES, decouper, etiqueter, lire

CLASSES = {"reference": Reference, "foret": Foret}
FAUSSE = "normal"


def charger_modele(chemin):
    detecteurs = {}
    for nom, d in joblib.load(chemin).items():
        detecteurs[nom] = CLASSES[nom]()
        vars(detecteurs[nom]).update(d["detecteur"])
        detecteurs[nom].seuil = d["seuil"]
    return detecteurs


def alertes(detecteur, fenetres):
    x = np.array([[float(f[v]) for v in VARIABLES] for f in fenetres])
    return detecteur.score(x) > detecteur.seuil


def attribuer(ts, debuts):
    """Scenario en cours a cet instant. debuts : (heure, nom), tries."""
    nom = FAUSSE
    for debut, scenario in debuts:
        if ts >= debut - 1:  # horloges de la sonde et d'ot-test01 decalees de moins de 0,1 s
            nom = scenario
    return nom


def ralentir(evenements, facteur):
    t0 = evenements[0]["ts"]
    return [{**e, "ts": t0 + (e["ts"] - t0) * facteur} for e in evenements]


def figer_niveau(evenements):
    return [{**e, "response_values": [500, *e["response_values"][1:]]}
            if e.get("address") == 0 and e.get("quantity") == 5 and e.get("response_values")
            else e for e in evenements]


JAMAIS_VUS = {
    "trafic de l'IHM inchange": lambda e: e,
    "IHM 2 % plus lente": lambda e: ralentir(e, 1.02),
    "IHM 5 % plus lente": lambda e: ralentir(e, 1.05),
    "niveau de cuve fige": figer_niveau,
}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("modele", type=Path)
    p.add_argument("trafic", type=Path, help="modbus_detailed.log de l'essai")
    p.add_argument("journal", type=Path, help="journal de tests/scenarios/run.py")
    p.add_argument("notices", type=Path, help="notice.log de l'essai")
    a = p.parse_args(argv)

    detecteurs = charger_modele(a.modele)
    evenements = lire([a.trafic])
    journal = [json.loads(ligne) for ligne in a.journal.read_text().splitlines()]
    perdues = etiqueter(evenements, [r for r in journal if "tid" in r])
    if perdues:
        print(f"erreur : {len(perdues)} requetes du journal introuvables", file=sys.stderr)
        return 2
    debuts = sorted((r["debut"], r["scenario"]) for r in journal if "debut" in r)
    premiere = {}  # premiere requete vue par la sonde
    for e in evenements:
        if "scenario" in e:
            premiere.setdefault(e["scenario"], e["ts"])

    notices = [json.loads(ligne) for ligne in a.notices.read_text().splitlines()]
    notices = [n for n in notices if n["note"].startswith("OTModbus::")]
    regles = {}
    for n in sorted(notices, key=lambda n: n["ts"]):
        regles.setdefault(attribuer(n["ts"], debuts), []).append(n["ts"])

    fenetres = list(decouper(evenements))
    vues = {nom: alertes(d, fenetres) for nom, d in detecteurs.items()}

    print(f"{'delai avant alerte (s)':26}{'regles':>10}" + "".join(f"{n:>12}" for n in vues))
    trouves = {nom: 0 for nom in ("regles", *vues)}
    for debut, scenario in debuts:
        t0 = premiere.get(scenario)
        cases = []
        if scenario in regles:
            trouves["regles"] += 1
            # Sans requete Modbus (acces-api), seul le debut du scenario est connu.
            cases.append(f"{max(0, regles[scenario][0] - (t0 or debut)):.1f}")
        else:
            cases.append("-")
        for nom, al in vues.items():
            fins = [f["debut"] + DUREE for f, v in zip(fenetres, al, strict=True)
                    if v and scenario in f["scenario"].split("+")]
            trouves[nom] += bool(fins)
            cases.append(f"{fins[0] - t0:.1f}" if fins else "-")
        print(f"{scenario:26}{cases[0]:>10}" + "".join(f"{c:>12}" for c in cases[1:]))
    print(f"{'scenarios vus':26}" + f"{trouves['regles']:>7}/{len(debuts)}"
          + "".join(f"{trouves[n]:>9}/{len(debuts)}" for n in vues))

    ecart = np.array([bool(f["scenario"]) for f in fenetres])
    print(f"\n{'par fenetre':26}{'':>10}" + "".join(f"{n:>12}" for n in vues))
    for titre, calcul in (
            ("rappel", lambda al: f"{(al & ecart).sum()}/{ecart.sum()}"),
            ("precision", lambda al: f"{(al & ecart).sum()}/{al.sum()}" if al.any() else "-"),
            ("fausses alertes", lambda al: f"{(al & ~ecart).sum()}/{(~ecart).sum()}")):
        print(f"{titre:36}" + "".join(f"{calcul(al):>12}" for al in vues.values()))
    print(f"regles : {len(notices)} notices, dont {len(regles.get(FAUSSE, []))} hors scenario")

    ihm = [{k: v for k, v in e.items() if k != "scenario"} for e in evenements
           if e["id.orig_h"] != SOURCE_TEST]
    print(f"\n{'jamais vus, fenetres':36}" + "".join(f"{n:>12}" for n in vues))
    for titre, deformer in JAMAIS_VUS.items():
        f = list(decouper(deformer(ihm)))
        print(f"{titre:36}" + "".join(f"{f'{alertes(d, f).sum()}/{len(f)}':>12}"
                                      for d in detecteurs.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
