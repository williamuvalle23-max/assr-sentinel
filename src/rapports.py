"""
ASSR Sentinel - Owenn : rapports.

  - rapport CSV de la supervision (out/supervision.csv) ;
  - rapport JSON des alertes et incidents (out/security_report.json) ;
  - résumé texte affiché dans la console et enregistré (out/summary.txt).
"""

import csv
import json
import os

from src.incidents import count_open
from src.supervision import pourcentage_disponible

COLONNES_CSV = ["date", "machine_id", "machine_name", "ipv4", "service", "port", "status"]


def creer_dossier(chemin_fichier):
    """Crée le dossier qui doit contenir le fichier, s'il n'existe pas."""
    dossier = os.path.dirname(chemin_fichier)
    if dossier != "":
        os.makedirs(dossier, exist_ok=True)


def export_supervision_csv(resultats, chemin):
    """Écrit un fichier CSV : une ligne par contrôle de service."""
    creer_dossier(chemin)
    # newline="" évite les lignes vides en plus sous Windows
    with open(chemin, "w", encoding="utf-8", newline="") as fichier:
        ecrivain = csv.DictWriter(fichier, fieldnames=COLONNES_CSV, delimiter=";")
        ecrivain.writeheader()
        for ligne in resultats:
            ecrivain.writerow(ligne)


def export_security_json(alertes, incidents, chemin):
    """Écrit un fichier JSON avec un résumé, les alertes et les incidents."""
    creer_dossier(chemin)
    rapport = {
        "summary": {
            "alerts": len(alertes),
            "incidents": len(incidents),
            "open_incidents": count_open(incidents),
        },
        "alerts": alertes,
        "incidents": incidents,
    }
    with open(chemin, "w", encoding="utf-8") as fichier:
        json.dump(rapport, fichier, indent=2, ensure_ascii=False)


def build_console_summary(supervision, analyse, incidents, anomalies_inventaire):
    """Construit le résumé texte. supervision ou analyse valent None
    si l'étape n'a pas encore été lancée."""
    lignes = []
    lignes.append("========== RÉSUMÉ ASSR SENTINEL ==========")

    lignes.append("Services indisponibles :")
    if supervision is None:
        lignes.append("  supervision pas encore lancée (choix 2)")
    else:
        bilan = supervision["global"]
        lignes.append("  " + str(bilan["UP"]) + " UP, " + str(bilan["DOWN"]) + " DOWN, "
                      + str(bilan["ERROR"]) + " ERROR -> "
                      + str(pourcentage_disponible(bilan)) + " % disponibles")
        for resultat in supervision["results"]:
            if resultat["status"] != "UP":
                lignes.append("  - " + resultat["machine_id"] + " " + resultat["service"]
                              + " (port " + str(resultat["port"]) + ") : " + resultat["status"])

    lignes.append("IP suspectes (top 3 des échecs) :")
    if analyse is None:
        lignes.append("  analyse des logs pas encore lancée (choix 3)")
    else:
        for nombre, ip in analyse["top_ips"]:
            lignes.append("  - " + ip + " : " + str(nombre) + " échec(s)")
        lignes.append("  lignes de logs non reconnues : " + str(len(analyse["unrecognized"])))

    lignes.append("Incidents ouverts : " + str(count_open(incidents)) + " sur " + str(len(incidents)))
    for incident in incidents:
        if incident["status"] != "RESOLVED":
            lignes.append("  - " + incident["id"] + " [" + incident["status"] + "] "
                          + incident["ip"] + " (" + incident["severity"] + ")")

    lignes.append("Anomalies de l'inventaire : " + str(len(anomalies_inventaire)))
    for anomalie in anomalies_inventaire:
        lignes.append("  - machine n°" + str(anomalie["numero"]) + " (" + anomalie["id"] + ") : "
                      + anomalie["probleme"])
    if supervision is not None:
        lignes.append("Scénarios rejetés : " + str(len(supervision["anomalies"])))
        for anomalie in supervision["anomalies"]:
            lignes.append("  - scénario n°" + str(anomalie["numero"]) + " : " + anomalie["probleme"])

    return "\n".join(lignes)   # "\n" = retour à la ligne


def export_summary_txt(texte, chemin):
    """Enregistre le résumé dans un fichier texte."""
    creer_dossier(chemin)
    with open(chemin, "w", encoding="utf-8") as fichier:
        fichier.write(texte + "\n")
