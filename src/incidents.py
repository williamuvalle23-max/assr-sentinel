"""
ASSR Sentinel - William : alertes, incidents et sauvegarde.

Ce module reçoit les alertes trouvées par logs.py. Il :
  - garde chaque alerte une seule fois (grâce à sa dedupe_key) ;
  - transforme une alerte en incident ;
  - fait évoluer l'incident : OPEN -> IN_PROGRESS -> RESOLVED ;
  - sauvegarde et recharge tout en JSON (out/alerts.json, out/incidents.json).
"""

import json
import os
from datetime import datetime

# Pour chaque statut : les statuts autorisés juste après
TRANSITIONS = {
    "OPEN": ["IN_PROGRESS"],
    "IN_PROGRESS": ["RESOLVED"],
    "RESOLVED": [],
}


def maintenant():
    """Date et heure actuelles, ex. 2026-11-30 14:05:12"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------
# Sauvegarde et chargement
# ---------------------------------------------------------------

def charger_liste(chemin):
    """Charge une liste depuis un fichier JSON.
    Fichier absent = premier lancement = liste vide."""
    if not os.path.exists(chemin):
        return []
    with open(chemin, "r", encoding="utf-8") as fichier:
        try:
            return json.load(fichier)
        except json.JSONDecodeError:
            # Surtout ne pas renvoyer [] : la prochaine sauvegarde effacerait tout
            raise ValueError("Fichier de sauvegarde abîmé : " + chemin
                             + " (réparez-le ou supprimez-le)")


def sauver_liste(liste, chemin):
    """Écrit une liste dans un fichier JSON (crée le dossier si besoin)."""
    dossier = os.path.dirname(chemin)
    if dossier != "":
        os.makedirs(dossier, exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as fichier:
        json.dump(liste, fichier, indent=2, ensure_ascii=False)


def load_alerts(chemin):
    return charger_liste(chemin)


def save_alerts(alertes, chemin):
    sauver_liste(alertes, chemin)


def load_incidents(chemin):
    return charger_liste(chemin)


def save_incidents(incidents, chemin):
    sauver_liste(incidents, chemin)


# ---------------------------------------------------------------
# Alertes
# ---------------------------------------------------------------

def prochain_numero(liste):
    """Renvoie le plus grand numéro déjà utilisé + 1.
    ex. ["INC-0001", "INC-0004"] -> 5. Liste vide -> 1."""
    plus_grand = 0
    for element in liste:
        numero = int(element["id"].split("-")[1])   # "INC-0004" -> "0004" -> 4
        if numero > plus_grand:
            plus_grand = numero
    return plus_grand + 1


def add_new_alerts(detectees, sauvegardees):
    """Ajoute à 'sauvegardees' seulement les alertes jamais vues.
    Renvoie la liste des alertes réellement ajoutées."""
    cles_connues = []
    for alerte in sauvegardees:
        cles_connues.append(alerte["dedupe_key"])

    nouvelles = []
    for alerte in detectees:
        if alerte["dedupe_key"] not in cles_connues:
            numero = prochain_numero(sauvegardees)
            alerte["id"] = "AL-" + str(numero).zfill(4)   # zfill(4) : 1 -> 0001
            sauvegardees.append(alerte)
            cles_connues.append(alerte["dedupe_key"])
            nouvelles.append(alerte)
    return nouvelles


# ---------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------

def chercher(liste, identifiant):
    """Renvoie l'élément qui a cet identifiant, ou None."""
    for element in liste:
        if element["id"] == identifiant:
            return element
    return None


def get_incident(incidents, incident_id):
    """Renvoie l'incident demandé. Erreur si l'identifiant n'existe pas."""
    incident = chercher(incidents, incident_id)
    if incident is None:
        raise ValueError("Incident inconnu : " + incident_id)
    return incident


def create_incident_from_alert(alert_id, alertes, incidents):
    """Crée un incident OPEN à partir d'une alerte existante."""
    alerte = chercher(alertes, alert_id)
    if alerte is None:
        raise ValueError("Alerte inconnue : " + alert_id)
    for incident in incidents:
        if incident["alert_id"] == alert_id:
            raise ValueError("L'alerte " + alert_id + " a déjà un incident : " + incident["id"])

    date = maintenant()
    incident = {
        "id": "INC-" + str(prochain_numero(incidents)).zfill(4),
        "alert_id": alert_id,
        "date_created": date,
        "date_updated": date,
        "status": "OPEN",
        "ip": alerte["ip"],
        "severity": alerte["severity"],
        "description": alerte["description"],
        "history": [{"date": date, "status": "OPEN"}],
    }
    incidents.append(incident)
    return incident


def update_incident_status(incidents, incident_id, nouveau_statut):
    """Change le statut d'un incident si la transition est autorisée."""
    incident = get_incident(incidents, incident_id)
    statut_actuel = incident["status"]
    if nouveau_statut not in TRANSITIONS[statut_actuel]:
        raise ValueError("Changement interdit : " + statut_actuel + " -> " + nouveau_statut)

    date = maintenant()
    incident["status"] = nouveau_statut
    incident["date_updated"] = date
    incident["history"].append({"date": date, "status": nouveau_statut})
    return incident


def filter_incidents(incidents, statut):
    """Renvoie les incidents qui ont ce statut ("" = tous)."""
    if statut == "":
        return incidents
    resultat = []
    for incident in incidents:
        if incident["status"] == statut:
            resultat.append(incident)
    return resultat


def count_open(incidents):
    """Nombre d'incidents pas encore résolus (OPEN ou IN_PROGRESS)."""
    nombre = 0
    for incident in incidents:
        if incident["status"] != "RESOLVED":
            nombre = nombre + 1
    return nombre
