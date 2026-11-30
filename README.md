# ASSR Sentinel

Application Python en ligne de commande pour un administrateur réseau :
inventaire des machines, supervision simulée des services, analyse des logs SSH
(règles R1 et R2), suivi des incidents et rapports.

Projet de synthèse Licence pro ASSR - équipe de 5 - du 23/11/2026 au 07/12/2026.

## Prérequis

- Python 3.11 ou plus récent (`python --version`, ou `python3 --version` sur Mac/Linux).
- Aucune bibliothèque à installer : uniquement la bibliothèque standard de Python.
- Aucun accès réseau : la supervision lit des scénarios dans un fichier.

## Lancer le programme

Toujours depuis le dossier ASSR-SENTINEL (celui qui contient main.py) :

```
python main.py                  # menu avec config.json
python main.py autre.json       # menu avec une autre configuration
python -m unittest discover -s tests -v    # les 42 tests automatisés
```

Menu : 1 inventaire, 2 supervision, 3 analyse des logs, 4 alertes et incidents,
5 export des rapports, 6 résumé, 0 quitter.

## Organisation des fichiers

| Fichier | Rôle | Personne |
| --- | --- | --- |
| src/inventory.py | lecture de config.json et de l'inventaire, validation | Wissam |
| src/supervision.py | supervision simulée UP / DOWN / ERROR | Walid |
| src/logs.py | lecture des logs SSH, règles R1 et R2 | Tom |
| src/incidents.py | alertes, incidents, sauvegarde JSON | William |
| main.py, src/rapports.py | menu, rapports CSV / JSON / TXT | Owenn |
| data/ | données fictives de démonstration | |
| tests/ | tests automatisés (unittest) | tous |
| out/ | fichiers créés par le programme (vide au départ) | |
| exemples/ | rapports d'exemple produits par une démo complète | Owenn |

## Configuration (config.json)

- `paths` : chemins des fichiers (inventaire, scénarios, logs, sauvegardes, dossier des rapports).
- `detection` : seuils des règles. `failures` = nombre d'échecs, `window_minutes` = durée en minutes.
- `log_year` : année ajoutée aux dates du format auth.log, qui n'ont pas d'année.

Pour utiliser d'autres données : changer les chemins dans config.json. Le code ne change pas.

## Formats de logs reconnus

```
Nov 23 10:02:00 srv-web-01 sshd[2110]: Failed password for admin from 203.0.113.20 port 51234 ssh2
2026-11-23 10:02:00;FAILED;admin;203.0.113.20
```

Les autres lignes sont comptées comme « non reconnues ».

## Règles de détection

- R1 : au moins N échecs depuis la même IP en M minutes.
- R2 : connexion réussie après au moins N échecs du même compte et de la même IP dans les M minutes avant.
- Pas de doublon : chaque alerte a une `dedupe_key` (règle + IP + date). Une alerte déjà
  sauvegardée n'est pas ajoutée une 2e fois. Une ligne de log présente 2 fois n'est comptée qu'une fois.

## Résultats attendus avec les données fournies

| Étape | Résultat |
| --- | --- |
| Inventaire | 5 machines valides, 4 anomalies |
| Supervision | 7 UP, 1 DOWN, 1 ERROR, 3 scénarios rejetés |
| Logs | 20 événements, 4 lignes non reconnues, 1 doublon, 3 alertes |
| 2e analyse | 0 nouvelle alerte |

## Limites connues

- Le format auth.log n'a pas d'année : on prend celle de `log_year`.
- Les fuseaux horaires ne sont pas gérés.
- Un service sans scénario n'apparaît pas dans le bilan.
- Supervision simulée seulement : pas de vrai test réseau.
