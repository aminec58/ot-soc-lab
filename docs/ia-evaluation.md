# L'IA fait-elle mieux que les règles ?

**Non.** Sur les 17 écarts joués sur le vrai lab, les règles en signalent 15, une simple moyenne en voit 14, et l'Isolation Forest aucun. La moyenne apporte quand même une chose : elle a vu une IHM qui ralentit, ce qu'aucune règle ne cherchait. Une règle a été écrite depuis.

## Les trois méthodes face au même essai

Apprentissage sur [23 h de trafic normal](baseline.md), jugement sur [l'essai du 25/12/2026](preuves/2026-12-25-essai-rejeu.txt). Chiffres : [sortie complète](preuves/2026-12-25-ia-evaluation.txt).

| | Règles Zeek | Référence simple | Isolation Forest |
|---|---|---|---|
| Écarts vus, sur 17 | **15** | 14 | 0 |
| Fausses alertes pendant l'essai | 0 | 0 sur 240 fenêtres | 0 sur 240 fenêtres |
| Rappel, par fenêtre | — | 57 sur 57 | 0 sur 57 |
| Délai après la première requête | Presque nul ; 2,6 s au plus | 0,1 à 3,3 s | — |
| Dit ce qui se passe | Oui : « écriture sur une consigne » | Non : « inhabituel » | Non |

- **Les 2 écarts que personne ne voit ici** sont des connexions sans échange Modbus. Deux règles Wazuh les visent ([matrice](matrice-couverture.md)).
- **La référence rate aussi l'accès à l'API 8443**, absent des journaux Modbus.
- **Pourquoi la forêt ne voit rien** : [explication](../ml/README.md#résultats).

## Des écarts que personne n'attendait

Fabriqués en déformant le trafic réel de l'IHM, sans rien rejouer sur le lab. Les règles sont jugées sur du trafic synthétique équivalent, avec une IHM 5 % plus lente.

| Écart | Règles Zeek | Référence simple | Isolation Forest |
|---|---|---|---|
| IHM plus lente de 2 % ou 5 % | Rien | **Toutes les fenêtres** | Rien |
| Niveau de cuve figé, programme en marche | Rien | Rien | Rien |

Une IHM ralentie peut annoncer une machine surchargée ou un relais placé entre l'IHM et l'automate. **La comparaison a donc servi à compléter les règles** : `Polling_Too_Slow` et `Level_Frozen` voient maintenant ces deux écarts, en disant pourquoi ([essais](preuves/2026-12-25-angles-morts.txt)). Le tableau montre l'état d'avant.

## Ce qu'il faut en retenir

- **Sur un réseau aussi régulier, des règles écrites à partir de la baseline suffisent**, et elles expliquent leur alerte.
- **La référence simple est un bon filet de sécurité**, pas une alerte critique.
- **L'Isolation Forest n'est pas adaptée ici.** Je la garde dans la comparaison, pas dans la détection.

## Réserves

- **Un seul essai.** Tous ses écarts viennent d'une seconde machine, ce qui suffit à déclencher la référence.
- **La référence a été corrigée après avoir vu cet essai** : 47 fausses alertes avant, 0 après ([détail](../ml/README.md#résultats)). À confirmer sur un autre.
- **240 fenêtres normales, c'est 20 minutes** : trop peu pour un taux de fausses alertes par jour.

## Refaire les chiffres

Les journaux ne sont pas publiés. Avec les vôtres, une commande refait tous les chiffres, sauf la colonne « Règles » du second tableau, qui vient des [tests Zeek](../tests/test_zeek_detect.py) ([essai](preuves/2026-12-25-ia-une-commande.txt)) :

```bash
python3 ml/fenetres.py normal/modbus_detailed.log -o normal.csv   # une seule fois
ml/evaluer.sh normal.csv essai/
```

[Retour au sommaire](README.md)
