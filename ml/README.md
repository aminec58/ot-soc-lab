# Détection d'anomalies (jalon 4)

Un modèle qui n'a vu que le trafic normal repère-t-il les écarts aussi bien que les règles ? **Pour l'instant, non** : une Isolation Forest entraînée sur 23 h réelles manque tous les écarts joués sur le vrai lab, depuis `ot-test01`.

```bash
pip install -r ml/requirements.txt
python3 ml/fenetres.py normal/modbus_detailed.log -o normal.csv
python3 ml/fenetres.py essai/modbus_detailed.log --journal essai.jsonl -o test.csv
python3 ml/entrainer.py normal.csv --test test.csv --exclure 1798057432 -o modele.joblib
```

`fenetres.py` n'a besoin que de Python 3. Données et modèles restent hors Git.

## Comment ça marche

1. Le trafic est découpé en fenêtres de 20 s, assez pour contenir deux cycles lents de 10 s. Une nouvelle fenêtre commence toutes les 5 s.
2. Chaque fenêtre est décrite par 11 variables lisibles par un analyste : nombre de maîtres, d'écritures, d'exceptions, rythme FC1, etc. La liste, avec l'intérêt de chacune, est en tête de `fenetres.py`. Ni adresse IP ni heure : le modèle apprendrait le lab par cœur.
3. Deux détecteurs apprennent le trafic normal : une **référence** (écart à la moyenne, en écarts-types) et une **Isolation Forest**.
4. Le seuil vise un budget de fausses alertes par jour, fixé avant de regarder les scénarios. C'est un objectif, pas une mesure : [sur la sonde](#en-continu-sur-la-sonde), il a d'abord été dépassé.
5. Chaque détecteur est entraîné deux fois : le script s'arrête si les scores diffèrent ([sortie](../docs/preuves/2026-12-25-ia-reproductible.txt)).

**Étiquettes.** Chaque requête du journal de [run.py](../tests/scenarios/README.md) est retrouvée dans les journaux par port source, transaction et heure. On n'étiquette donc pas une plage horaire au hasard.

## Résultats

Apprentissage sur [23 h de trafic réel](../docs/baseline.md), soit 16 560 fenêtres. Essai sur les [écarts joués sur le vrai lab](../docs/preuves/2026-12-25-essai-rejeu.txt) le 25/12/2026. [Sorties](../docs/preuves/2026-12-25-ia-ecarts-reels.txt). Les écarts simulés donnaient [le même résultat](../docs/preuves/2026-12-25-ia-23h-reelles.txt).

| | Référence simple | Isolation Forest | Règles Zeek |
|---|---|---|---|
| Écarts vus | 14 types sur 14, dans chaque fenêtre | **Aucun**, même avec 24 fausses alertes admises par jour | [14 types sur 14](../docs/preuves/2026-12-25-essai-rejeu.txt) |
| Trafic normal pendant l'essai | 0 fenêtre sur 240 en alerte, après correction | 0 sur 240 | Aucune alerte |

Le journal des essais contient 17 scénarios. Trois n'envoient aucune requête Modbus, comme l'accès à l'API 8443 : ils sont absents de ce tableau.

**Correction faite après avoir vu cet essai.** La référence donnait d'abord 47 fausses alertes sur 240. En 23 h, presque toutes les fenêtres contiennent 42 requêtes ; pendant l'essai, certaines en contenaient 41 ou 43, car une requête tombait sur le bord de la fenêtre. Un écart d'une requête compte maintenant comme une erreur de mesure. Le « 0 sur 240 » est donc obtenu sur les données qui ont servi à corriger : à confirmer sur un autre essai.

**Pourquoi la forêt ne voit rien.**

- Six variables ne changent jamais en 23 h : 1 maître, 0 écriture, 0 exception. Une Isolation Forest ne peut pas couper sur une variable constante : elle ignore donc une écriture.
- Elle ne mesure pas l'éloignement. 102 requêtes dans une fenêtre ne lui paraissent pas plus étranges que 43, le maximum appris.
- Le trafic réel a ses propres raretés, comme un intervalle de 1,017 s. Elles fixent un seuil que les écarts ne dépassent pas.

**Conclusion.** Sur un réseau aussi régulier, l'Isolation Forest n'apporte rien, telle quelle. La référence voit tout, mais l'épreuve est facile : chaque écart vient d'une seconde machine, et ce seul changement suffit à la déclencher. Les règles le voient déjà, en nommant la cause.

Un saut d'horloge du PC a touché 4 fenêtres. Elles sont retirées avec `--exclure`, sinon le modèle apprendrait qu'un trou de 2,7 s est normal. Un [premier essai](../docs/preuves/2026-12-23-ia-essai-simule.txt) sur dix minutes simulées avait servi à vérifier le code.

Comparaison complète avec les règles, délais et écarts jamais vus : [évaluation](../docs/ia-evaluation.md).

## En continu, sur la sonde

`score_stream.py` note le trafic au fil de l'eau avec la référence simple, la seule des deux méthodes qui voit les écarts. Quand le trafic devient inhabituel, il écrit une ligne avec les 3 variables les plus atypiques :

> Trafic inhabituel vers 10.50.10.10 : ecritures 2 (normal 0), fonctions 4 (normal 2), signatures_inconnues 2 (normal 0)

- **Zeek n'est pas ralenti.** Le programme lit son journal, rien de plus : priorité la plus basse, un dixième de processeur et 64 Mo au plus. Il n'a pas accès au réseau.
- **Rien à installer** : Python seul. `profil-normal.json` contient les moyennes apprises sur les 23 h, écrites par `entrainer.py -o`.
- **Pas d'alerte critique** : niveau 7 dans Wazuh, « signal » dans Kibana. Il dit « inhabituel », les règles disent pourquoi.
- **Une pause n'est pas une anomalie.** Quand la sonde a été suspendue ou éteinte, une ligne « reprise » donne la durée non surveillée. La première version y voyait une IHM muette ([avant et après](../docs/preuves/2026-12-26-score-pause.txt)). Correction vérifiée le 30/12/2026 sur deux vraies veilles du PC : une seule ligne « reprise » à chaque fois ([relevé](../docs/preuves/2026-12-30-rattrapage-kibana.txt)).
- **Un score par minute, même sans anomalie.** Sinon, un programme arrêté ressemblerait à un trafic normal.

**Sur la sonde depuis le 25/12/2026.** Une écriture envoyée par `ot-test01` à 16 h 32 apparaît dans Kibana 7 secondes plus tard, avec sa cause : « ecritures 1, maitres 2, fonctions 3 ». Le programme occupe 9 Mo, Zeek n'a perdu aucun paquet ([mesures](../docs/preuves/2026-12-25-score-en-service.txt), [essai préalable](../docs/preuves/2026-12-25-score-continu.txt)).

![Deux anomalies dans Kibana : le redémarrage de Zeek à 16 h 21, puis l'écriture à 16 h 32](../docs/images/kibana-score.png)

**4 fausses alertes en environ 5 h de trafic normal**, alors que le seuil en visait une par jour. Chaque fois, une seule requête de l'IHM est vue 29 à 190 ms trop tard.

**Correction : un retard isolé ne compte plus.** Il touche 4 fenêtres de suite, jamais 5. Quand seul le rythme est inhabituel, le programme attend donc la cinquième. Les 14 écarts de l'essai restent signalés aux mêmes heures, une IHM 2 % plus lente aussi, 20 s plus tard ([avant et après](../docs/preuves/2026-12-25-score-retard-isole.txt)).

- **Ce qui n'est plus signalé ici** : une coupure de l'IHM de quelques secondes. La règle `Polling_Silence` s'en charge à partir de 3 s ; en dessous, un retard isolé passe inaperçu du score.
- **Vérifié sur du trafic neuf** : aucune fausse alerte en 6 h 10 de trafic normal, en trois périodes ([25 et 26/12](../docs/preuves/2026-12-26-score-observation.txt), [30/12](../docs/preuves/2026-12-30-score-pauses.txt)). Le 30/12, 8 requêtes en retard (1,03 à 1,16 s d'intervalle) et un gel de la sonde de 6,2 s ont dépassé le seuil sans déclencher d'anomalie. C'est trop court pour annoncer un taux par jour.

```bash
# Sur soc-elastic01 : l'index, et le droit d'y écrire
sudo siem/elastic/installation/mettre-a-jour.sh
# Sur soc-zeek01
sudo install -D -m 644 -t /opt/ot-score ml/score_stream.py ml/fenetres.py ml/profil-normal.json
sudo install -m 644 ml/service/ot-score.service /etc/systemd/system/
sudo install -m 644 ml/service/ot-score.logrotate /etc/logrotate.d/ot-score
sudo install -m 600 siem/elastic/installation/filebeat.yml /etc/filebeat/filebeat.yml
sudo systemctl daemon-reload && sudo systemctl enable --now ot-score && sudo systemctl restart filebeat
```

Dans Kibana, Discover : `FROM logs-ot.score-default | WHERE event.kind == "signal"`.

## Ce que le modèle ne verra pas

- Les connexions sans échange Modbus (D12) et l'accès à l'API 8443 (D13) : ils ne sont pas dans `modbus_detailed.log`.
- La cause : il dit « inhabituel », la règle dit « écriture d'une consigne ». Il ne remplace pas les règles et ne doit pas ouvrir seul une alerte critique.

[Retour à l'accueil](../README.md)
