#!/usr/bin/env python3
"""Transforme modbus_detailed.log en fenetres decrites par quelques variables.

  python3 ml/fenetres.py modbus_detailed.log -o normal.csv
  python3 ml/fenetres.py modbus_detailed.log --journal essai.jsonl -o test.csv

--journal : journal de tests/scenarios/run.py. Chaque requete y est retrouvee par port
source, transaction et heure ; une fenetre porte le nom des scenarios qu'elle contient.

Une fenetre regroupe tout ce que recoit un automate, tous maitres confondus : on voit
ainsi l'intrus s'ajouter au trafic de l'IHM, et l'IHM se taire. Ni adresse IP ni heure
dans les variables : le modele apprendrait le lab par coeur.
"""
import argparse
import csv
import gzip
import json
import statistics
import sys
from bisect import bisect_left
from pathlib import Path

DUREE, PAS = 20.0, 5.0  # 20 s : deux cycles lents de 10 s
SIGNATURES = {("READ_COILS", 0, 4), ("READ_HOLDING_REGISTERS", 0, 5),
              ("READ_HOLDING_REGISTERS", 1024, 4)}
SOURCE_TEST = "10.50.10.66"

# nom : ce que la variable apporte a la detection
VARIABLES = {
    "requetes": "un outil s'ajoute au polling, ou l'IHM se tait",
    "maitres": "un second client parle a l'automate",
    "fonctions": "une fonction jamais utilisee apparait",
    "signatures_inconnues": "bonne fonction, mais adresse ou quantite inhabituelle",
    "units": "quelqu'un cherche d'autres equipements",
    "ecritures": "quelqu'un agit sur le procede",
    "exceptions": "l'automate refuse des demandes",
    "fc1_intervalle_max": "l'IHM ralentit ou s'arrete",
    "fc1_intervalle_min": "un second logiciel s'intercale",
    "fc1_ecart_type": "le rythme devient irregulier",
    "niveau_amplitude": "la cuve bouge trop vite, ou plus du tout",
}


def lire(chemins):
    """Evenements tries par heure, une fois chacun. Zeek archive ses journaux en .gz.

    A la fin de chaque connexion, ICSNPP ecrit avec matched=false toutes les requetes
    encore sans reponse, celles des autres connexions comprises. La meme requete revient
    donc plusieurs fois : on garde sa ligne appariee, ou une seule si elle n'en a pas.
    """
    evenements = {}
    for chemin in chemins:
        with (gzip.open if chemin.suffix == ".gz" else open)(chemin, "rt") as f:
            for e in (json.loads(ligne) for ligne in f if ligne.strip()):
                cle = e["uid"], e.get("tid"), e["ts"]
                if e.get("matched") or cle not in evenements:
                    evenements[cle] = e
    return sorted(evenements.values(), key=lambda e: e["ts"])


def etiqueter(evenements, journal):
    """Ajoute le scenario a chaque requete du journal. Renvoie celles introuvables."""
    par_cle = {}
    for e in evenements:
        if e["id.orig_h"] == SOURCE_TEST:
            par_cle.setdefault((e["id.orig_p"], e["tid"]), []).append(e)
    perdues = []
    for r in journal:
        for e in par_cle.get((r["port"], r["tid"]), []):
            if "scenario" not in e and abs(e["ts"] - r["ts"]) < 2:
                e["scenario"] = r["scenario"]
                break
        else:
            perdues.append(r)
    return perdues


def variables(evenements):
    """Decrit une fenetre. Meme fonction pour l'entrainement et le temps reel."""
    fc1 = [e["ts"] for e in evenements if e.get("func") == "READ_COILS"]
    # Sans deux lectures FC1, l'intervalle vaut au moins la fenetre entiere.
    ecarts = [b - a for a, b in zip(fc1, fc1[1:], strict=False)] or [DUREE]
    niveaux = [e["response_values"][0] for e in evenements
               if e.get("address") == 0 and e.get("quantity") == 5 and e.get("response_values")]
    fonctions = [e.get("func", "") for e in evenements]
    return {
        "requetes": len(evenements),
        "maitres": len({e["id.orig_h"] for e in evenements}),
        "fonctions": len(set(fonctions)),
        "signatures_inconnues": sum((e.get("func"), e.get("address"), e.get("quantity"))
                                    not in SIGNATURES for e in evenements),
        "units": len({e.get("unit") for e in evenements}),
        "ecritures": sum("WRITE" in f for f in fonctions),
        "exceptions": sum("exception_code" in e for e in evenements),
        "fc1_intervalle_max": max(ecarts),
        "fc1_intervalle_min": min(ecarts),
        "fc1_ecart_type": statistics.pstdev(ecarts),
        "niveau_amplitude": max(niveaux) - min(niveaux) if niveaux else 0,
    }


def decouper(evenements):
    """Fenetres completes de DUREE secondes, une toutes les PAS secondes."""
    par_automate = {}
    for e in evenements:
        par_automate.setdefault(e["id.resp_h"], []).append(e)
    for suite in par_automate.values():
        heures = [e["ts"] for e in suite]
        for n in range(int((heures[-1] - heures[0] - DUREE) // PAS) + 1):
            debut = heures[0] + n * PAS
            contenu = suite[bisect_left(heures, debut):bisect_left(heures, debut + DUREE)]
            yield {"debut": round(debut, 3),
                   "scenario": "+".join(sorted({e["scenario"] for e in contenu
                                                if "scenario" in e})),
                   **variables(contenu)}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("journaux", nargs="+", type=Path, help="modbus_detailed.log, .gz admis")
    p.add_argument("--journal", type=Path, help="journal de run.py")
    p.add_argument("-o", "--sortie", type=Path, required=True)
    a = p.parse_args(argv)

    evenements = lire(a.journaux)
    if not evenements:
        print("erreur : aucun evenement", file=sys.stderr)
        return 2
    trous = sum(b["ts"] - a_["ts"] > 3 for a_, b in zip(evenements, evenements[1:], strict=False))
    sans_reponse = sum(e.get("matched") is False for e in evenements)
    print(f"{len(evenements)} evenements, {trous} trou(s) de plus de 3 s, "
          f"{sans_reponse} sans reponse")

    if a.journal:
        lignes = [json.loads(ligne) for ligne in a.journal.read_text().splitlines()]
        requetes = [r for r in lignes if "tid" in r]
        perdues = etiqueter(evenements, requetes)
        print(f"{len(requetes) - len(perdues)} requetes du journal retrouvees sur {len(requetes)}")
        for r in perdues:
            print(f"  absente : {r['scenario']}, FC{r['fc']}")

    fenetres = list(decouper(evenements))
    with open(a.sortie, "w", newline="") as f:
        w = csv.DictWriter(f, ["debut", "scenario", *VARIABLES])
        w.writeheader()
        w.writerows(fenetres)
    ecarts = sum(bool(f["scenario"]) for f in fenetres)
    print(f"{len(fenetres)} fenetres : {len(fenetres) - ecarts} normales, "
          f"{ecarts} avec un scenario")
    return 0


if __name__ == "__main__":
    sys.exit(main())
