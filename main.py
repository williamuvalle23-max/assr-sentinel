"""
ASSR Sentinel - Owenn : menu et intégration.

C'est le seul fichier qui fait des input() et des print().
Il appelle les fonctions des 4 modules dans le bon ordre.

Lancement (depuis le dossier du projet) :
    python main.py                  -> utilise config.json
    python main.py autre.json       -> utilise une autre configuration
"""

import os
import sys

from src import incidents as inc
from src.inventory import filter_by_environment, load_config, load_inventory
from src.logs import analyze_logs
from src.rapports import (build_console_summary, export_security_json,
                          export_summary_txt, export_supervision_csv)
from src.supervision import load_scenarios, pourcentage_disponible, run_simulation

MENU = """
========== ASSR SENTINEL ==========
1. Charger et valider l'inventaire
2. Exécuter une supervision simulée
3. Analyser les journaux SSH
4. Consulter et mettre à jour les incidents
5. Exporter les rapports
6. Afficher le résumé
0. Quitter"""

MENU_INCIDENTS = """
----- Alertes et incidents -----
1. Lister les alertes
2. Transformer une alerte en incident
3. Lister les incidents
4. Voir le détail d'un incident
5. Changer le statut d'un incident
0. Retour"""


# ---------------------------------------------------------------
# Une fonction par choix du menu
# ---------------------------------------------------------------

def choix_inventaire(etat):
    machines, anomalies = load_inventory(etat["config"]["paths"]["inventory"])
    etat["machines"] = machines
    etat["anomalies_inventaire"] = anomalies
    print(len(machines), "machine(s) valide(s),", len(anomalies), "anomalie(s)")
    if len(machines) == 0:
        print("Inventaire vide : aucune machine à surveiller.")
    for machine in machines:
        print("  ", machine["id"], "-", machine["ipv4"], "-", machine["environment"])
    for anomalie in anomalies:
        print("   ! machine n°" + str(anomalie["numero"]), "(" + anomalie["id"] + ") :", anomalie["probleme"])

    environnement = input("Filtrer par environnement (production / test, Entrée = non) : ").strip()
    if environnement != "":
        filtrees = filter_by_environment(machines, environnement)
        print(len(filtrees), "machine(s) en", environnement, ":")
        for machine in filtrees:
            print("  ", machine["id"], "-", machine["name"])


def choix_supervision(etat):
    if etat["machines"] is None:
        print("Chargez d'abord l'inventaire (choix 1).")
        return
    scenarios = load_scenarios(etat["config"]["paths"]["scenarios"])
    supervision = run_simulation(etat["machines"], scenarios)
    etat["supervision"] = supervision

    print("Bilan par machine :")
    for machine_id in supervision["by_machine"]:
        bilan = supervision["by_machine"][machine_id]
        print("  ", machine_id, ": UP =", bilan["UP"], " DOWN =", bilan["DOWN"], " ERROR =", bilan["ERROR"])
    bilan = supervision["global"]
    print("Bilan global :", bilan["UP"], "UP,", bilan["DOWN"], "DOWN,", bilan["ERROR"], "ERROR sur",
          bilan["total"], "contrôle(s) ->", pourcentage_disponible(bilan), "% disponibles")
    for anomalie in supervision["anomalies"]:
        print("   ! scénario n°" + str(anomalie["numero"]), ":", anomalie["probleme"])


def choix_logs(etat):
    config = etat["config"]
    analyse = analyze_logs(config["paths"]["ssh_logs"], config["detection"], config.get("log_year", 2026))
    etat["analyse"] = analyse

    nb_echecs = 0
    for evenement in analyse["events"]:
        if evenement["event"] == "FAILED":
            nb_echecs = nb_echecs + 1
    print(len(analyse["events"]), "événement(s) dont", nb_echecs, "échec(s)")
    print("Lignes non reconnues :", len(analyse["unrecognized"]), "| lignes en double ignorées :", analyse["duplicates"])
    print("Top 3 des IP en échec :")
    for nombre, ip in analyse["top_ips"]:
        print("  ", ip, ":", nombre, "échec(s)")
    print("Échecs par compte :", analyse["failures_by_account"])

    nouvelles = inc.add_new_alerts(analyse["alerts"], etat["alertes"])
    inc.save_alerts(etat["alertes"], config["paths"]["alerts"])
    print(len(analyse["alerts"]), "alerte(s) détectée(s), dont", len(nouvelles), "nouvelle(s) :")
    for alerte in nouvelles:
        print("  ", alerte["id"], alerte["rule"], alerte["ip"], "[" + alerte["severity"] + "]", alerte["description"])


def afficher_incident(incident):
    print(incident["id"], "[" + incident["status"] + "]", incident["ip"], "(" + incident["severity"] + ")")
    print("   alerte :", incident["alert_id"], "| créé le", incident["date_created"],
          "| modifié le", incident["date_updated"])
    print("  ", incident["description"])
    for etape in incident["history"]:
        print("   historique :", etape["date"], "->", etape["status"])


def choix_incidents(etat):
    chemin_incidents = etat["config"]["paths"]["incidents"]
    while True:
        print(MENU_INCIDENTS)
        choix = input("Votre choix : ").strip()
        try:
            if choix == "0":
                return
            elif choix == "1":
                if len(etat["alertes"]) == 0:
                    print("Aucune alerte. Lancez d'abord l'analyse des logs (choix 3).")
                for alerte in etat["alertes"]:
                    print("  ", alerte["id"], alerte["rule"], alerte["date"], alerte["ip"], "[" + alerte["severity"] + "]")
            elif choix == "2":
                alert_id = input("Identifiant de l'alerte (ex. AL-0001) : ").strip().upper()
                incident = inc.create_incident_from_alert(alert_id, etat["alertes"], etat["incidents"])
                inc.save_incidents(etat["incidents"], chemin_incidents)
                print("Incident", incident["id"], "créé.")
            elif choix == "3":
                statut = input("Statut à afficher (OPEN, IN_PROGRESS, RESOLVED, Entrée = tous) : ").strip().upper()
                liste = inc.filter_incidents(etat["incidents"], statut)
                if len(liste) == 0:
                    print("Aucun incident.")
                for incident in liste:
                    print("  ", incident["id"], "[" + incident["status"] + "]", incident["ip"], "(" + incident["severity"] + ")")
            elif choix == "4":
                incident_id = input("Identifiant de l'incident (ex. INC-0001) : ").strip().upper()
                afficher_incident(inc.get_incident(etat["incidents"], incident_id))
            elif choix == "5":
                incident_id = input("Identifiant de l'incident : ").strip().upper()
                statut = input("Nouveau statut (IN_PROGRESS ou RESOLVED) : ").strip().upper()
                inc.update_incident_status(etat["incidents"], incident_id, statut)
                inc.save_incidents(etat["incidents"], chemin_incidents)
                print(incident_id, "est maintenant", statut)
            else:
                print("Choix inconnu : tapez un numéro du menu.")
        except ValueError as erreur:
            print("Erreur :", erreur)


def choix_resume(etat):
    texte = build_console_summary(etat["supervision"], etat["analyse"], etat["incidents"],
                                  etat["anomalies_inventaire"])
    print(texte)
    return texte


def choix_export(etat):
    dossier = etat["config"]["paths"]["reports_dir"]
    if etat["supervision"] is None:
        print("Supervision pas encore lancée : pas de rapport CSV (faites le choix 2).")
    else:
        chemin = os.path.join(dossier, "supervision.csv")
        export_supervision_csv(etat["supervision"]["results"], chemin)
        print("Rapport CSV écrit :", chemin)
    chemin = os.path.join(dossier, "security_report.json")
    export_security_json(etat["alertes"], etat["incidents"], chemin)
    print("Rapport JSON écrit :", chemin)
    texte = build_console_summary(etat["supervision"], etat["analyse"], etat["incidents"],
                                  etat["anomalies_inventaire"])
    chemin = os.path.join(dossier, "summary.txt")
    export_summary_txt(texte, chemin)
    print("Résumé texte écrit :", chemin)


# ---------------------------------------------------------------
# Programme principal
# ---------------------------------------------------------------

def boucle_menu(etat):
    """Affiche le menu principal jusqu'à ce que l'utilisateur tape 0."""
    while True:
        print(MENU)
        choix = input("Votre choix : ").strip()
        # try / except : une erreur affiche un message, puis le menu revient
        try:
            if choix == "0":
                print("Au revoir.")
                return 0
            elif choix == "1":
                choix_inventaire(etat)
            elif choix == "2":
                choix_supervision(etat)
            elif choix == "3":
                choix_logs(etat)
            elif choix == "4":
                choix_incidents(etat)
            elif choix == "5":
                choix_export(etat)
            elif choix == "6":
                choix_resume(etat)
            else:
                print("Choix inconnu : tapez un numéro entre 0 et 6.")
        except (OSError, ValueError) as erreur:
            # OSError regroupe FileNotFoundError, PermissionError...
            print("Erreur :", erreur)


def main():
    # Quelle configuration ? config.json par défaut, ou celle donnée après "python main.py"
    chemin_config = "config.json"
    if len(sys.argv) > 1:
        chemin_config = sys.argv[1]

    try:
        config = load_config(chemin_config)
        etat = {
            "config": config,
            "machines": None,
            "anomalies_inventaire": [],
            "supervision": None,
            "analyse": None,
            # Les sauvegardes sont rechargées dès le démarrage
            "alertes": inc.load_alerts(config["paths"]["alerts"]),
            "incidents": inc.load_incidents(config["paths"]["incidents"]),
        }
    except (OSError, ValueError) as erreur:
        print("Erreur au démarrage :", erreur)
        return 1   # code de sortie non nul = le programme s'est arrêté sur une erreur

    print(len(etat["incidents"]), "incident(s) sauvegardé(s) rechargé(s).")
    try:
        return boucle_menu(etat)
    except (KeyboardInterrupt, EOFError):
        # Ctrl+C (ou fin de la saisie) : on quitte proprement, sans message d'erreur Python
        print("\nArrêt du programme.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
