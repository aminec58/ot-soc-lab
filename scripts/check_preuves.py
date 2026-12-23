#!/usr/bin/env python3
"""Verifie que chaque commit d'une plage est rattache a une preuve.

  python3 scripts/check_preuves.py origin/main..HEAD

Derniere ligne attendue dans le message, une par preuve :
  Preuve: docs/preuves/2026-12-23-exemple.txt      (fichier present dans le commit)
  Preuve: https://github.com/aminec58/ot-soc-lab/actions/runs/123   (execution de la CI)

Code retour : 0 conforme, 1 preuve absente ou invalide, 2 plage illisible.
"""
import re
import subprocess
import sys

DOSSIERS = ("docs/preuves/", "docs/images/")
INDEX = "docs/preuves/README.md"  # un index n'est pas une preuve
URL_CI = re.compile(r"https://github\.com/aminec58/ot-soc-lab/actions/runs/\d+")
LIGNE = re.compile(r"^Preuve ?:[ \t]*(.*?)[ \t]*$", re.MULTILINE)


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def fichier_present(commit, chemin):
    try:
        return git("cat-file", "-t", f"{commit}:{chemin}").strip() == "blob"
    except subprocess.CalledProcessError:
        return False


def defauts(commit, message):
    """Liste les raisons pour lesquelles le commit n'est pas prouve."""
    preuves = LIGNE.findall(message)
    if not preuves:
        return ["aucune ligne « Preuve: »"]
    erreurs = []
    for preuve in preuves:
        if URL_CI.fullmatch(preuve):
            continue
        if not preuve.startswith(DOSSIERS) or preuve == INDEX:
            erreurs.append(f"preuve non admise : {preuve or '(vide)'}")
        elif not fichier_present(commit, preuve):
            erreurs.append(f"fichier absent du commit : {preuve}")
    return erreurs


def main(argv):
    if len(argv) != 1:
        print("usage : check_preuves.py BASE..TETE", file=sys.stderr)
        return 2
    try:
        commits = git("rev-list", "--reverse", "--no-merges", argv[0], "--").split()
    except subprocess.CalledProcessError as e:
        print(e.stderr.strip(), file=sys.stderr)
        return 2
    code = 0
    for commit in commits:
        message = git("show", "-s", "--format=%B", commit)
        erreurs = defauts(commit, message)
        print(f"[{'ECHEC' if erreurs else 'OK'}] {commit[:7]} {message.splitlines()[0]}")
        for erreur in erreurs:
            print(f"        {erreur}")
            code = 1
    print(f"{len(commits)} commit(s) controle(s)")
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
