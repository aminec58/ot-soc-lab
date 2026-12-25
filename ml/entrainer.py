#!/usr/bin/env python3
"""Compare deux detecteurs entraines sur le seul trafic normal.

  python3 ml/entrainer.py normal.csv --test test.csv --exclure 1798057432

  reference : plus grand ecart a la moyenne, en ecarts-types, toutes variables confondues
  foret     : Isolation Forest de scikit-learn

Le trafic normal est coupe dans l'ordre du temps, 70 % pour apprendre et 30 % pour
fixer le seuil. Le melanger ferait voir le futur au modele. Le seuil suit un budget
de fausses alertes par jour ; il est fixe avant d'ouvrir le fichier de test.

--exclure : heure (epoch) d'un incident connu, comme un saut d'horloge. Toute fenetre
qui la contient est retiree, sinon le modele apprendrait que l'incident est normal.
"""
import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import sklearn
from fenetres import DUREE, PAS, VARIABLES
from sklearn.ensemble import IsolationForest

GRAINE = 7
# Une variable constante dans le trafic normal a un ecart-type nul. Sans plancher, la
# division est impossible ; avec, le moindre changement reste tres visible.
PLANCHER = 1e-3
# Une requete qui tombe sur le bord d'une fenetre est comptee d'un cote ou de l'autre.
# Un ecart d'une unite est donc une erreur de mesure, pas un evenement.
PLANCHERS = np.array([1 if v == "requetes" else PLANCHER for v in VARIABLES])


class Reference:
    def fit(self, x):
        self.moyenne, self.ecart = x.mean(0), np.maximum(x.std(0), PLANCHERS)
        return self

    def score(self, x):
        return (np.abs(x - self.moyenne) / self.ecart).max(1)


class Foret:
    def fit(self, x):
        self.modele = IsolationForest(n_estimators=200, random_state=GRAINE).fit(x)
        return self

    def score(self, x):
        return -self.modele.score_samples(x)


def charger(chemin):
    with open(chemin, newline="") as f:
        lignes = list(csv.DictReader(f))
    return (np.array([[float(ligne[v]) for v in VARIABLES] for ligne in lignes]),
            [ligne["scenario"] for ligne in lignes],
            np.array([float(ligne["debut"]) for ligne in lignes]))


def seuil(scores, budget):
    """Valeur depassee par au plus budget fenetres par jour, d'apres la validation."""
    jours = len(scores) * PAS / 86400
    permises = int(budget * jours)
    return float(np.sort(scores)[::-1][permises])


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("normal", type=Path)
    p.add_argument("--test", type=Path)
    p.add_argument("--budget", type=float, default=1, help="fausses alertes par jour admises")
    p.add_argument("--exclure", type=float, nargs="*", default=[], metavar="HEURE")
    p.add_argument("-o", "--modele", type=Path, help="fichier joblib a ecrire")
    a = p.parse_args(argv)

    x, etiquettes, debuts = charger(a.normal)
    if any(etiquettes):
        print("erreur : le trafic d'apprentissage contient un scenario", file=sys.stderr)
        return 2
    for heure in a.exclure:
        garder = (debuts > heure) | (debuts + DUREE <= heure)
        print(f"exclusion a {heure:.0f} : {int((~garder).sum())} fenetres retirees")
        x, debuts = x[garder], debuts[garder]
    coupe = int(len(x) * 0.7)
    # Les fenetres se recouvrent : on laisse un vide pour qu'aucune ne soit des deux cotes.
    apprentissage, validation = x[:coupe], x[coupe + int(DUREE / PAS):]
    if len(validation) < 20:
        print("erreur : pas assez de trafic normal", file=sys.stderr)
        return 2
    print(f"apprentissage {len(apprentissage)} fenetres, validation {len(validation)} "
          f"({len(validation) * PAS / 3600:.1f} h)")
    figees = [v for v, e in zip(VARIABLES, apprentissage.std(0), strict=True) if e == 0]
    print(f"variables constantes dans le trafic normal : {', '.join(figees) or 'aucune'}")

    detecteurs = {}
    for nom, classe in (("reference", Reference), ("foret", Foret)):
        d = classe().fit(apprentissage)
        scores = d.score(validation)
        # Second entrainement : sans resultat reproductible, le seuil ne voudrait rien dire.
        assert np.array_equal(scores, classe().fit(apprentissage).score(validation))
        detecteurs[nom] = (d, seuil(scores, a.budget))
        fausses = int((scores > detecteurs[nom][1]).sum())
        par_jour = fausses / (len(validation) * PAS / 86400)
        print(f"{nom:10} seuil {detecteurs[nom][1]:.3f}, {fausses} fausse(s) alerte(s) en "
              f"validation, soit {par_jour:.1f} par jour ; deux entrainements, memes scores")

    if a.modele:
        joblib.dump({nom: {"detecteur": vars(d), "seuil": s}
                     for nom, (d, s) in detecteurs.items()}, a.modele)
        infos = {"variables": list(VARIABLES), "duree_s": DUREE, "pas_s": PAS, "graine": GRAINE,
                 "budget_par_jour": a.budget, "exclusions": a.exclure,
                 "scikit-learn": sklearn.__version__, "numpy": np.__version__,
                 "donnees_sha256": hashlib.sha256(a.normal.read_bytes()).hexdigest()}
        # Tout ce qu'il faut a score_stream.py, sans numpy ni scikit-learn.
        reference, limite = detecteurs["reference"]
        infos["seuil"] = limite
        infos["reference"] = {v: {"moyenne": float(m), "ecart": float(e)} for v, m, e in
                              zip(VARIABLES, reference.moyenne, reference.ecart, strict=True)}
        a.modele.with_suffix(".json").write_text(json.dumps(infos, indent=2) + "\n")

    if a.test:
        x, etiquettes, _ = charger(a.test)
        alertes = {nom: d.score(x) > s for nom, (d, s) in detecteurs.items()}
        normales = np.array([not e for e in etiquettes])
        print(f"\n{'fenetres en alerte':26}{'reference':>12}{'foret':>12}")
        scenarios = sorted({s for e in etiquettes for s in e.split("+") if s})
        for s in scenarios:
            ici = np.array([s in e.split("+") for e in etiquettes])
            print(f"{s:26}" + "".join(f"{f'{int(al[ici].sum())}/{ici.sum()}':>12}"
                                      for al in alertes.values()))
        print(f"{'trafic normal (faux)':26}" + "".join(
            f"{f'{int(al[normales].sum())}/{normales.sum()}':>12}" for al in alertes.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
