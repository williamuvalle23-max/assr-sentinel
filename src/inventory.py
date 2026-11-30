"""
ASSR Sentinel - Wissam : inventaire et configuration.

Ce module :
  - lit config.json (chemins des fichiers + seuils de détection) ;
  - lit l'inventaire des machines (inventory.json) ;
  - vérifie chaque machine : une machine fausse est rejetée,
    les autres sont gardées ;
  - filtre les machines par environnement (production ou test).

Il ne fait ni input() ni print() : c'est main.py qui affiche.
"""

import json
import os

ENVIRONNEMENTS = ["production", "test"]
CHAMPS_MACHINE = ["id", "name", "ipv4", "environment", "services"]
CHEMINS_OBLIGATOIRES = ["inventory", "scenarios", "ssh_logs", "alerts", "incidents", "reports_dir"]


def lire_json(chemin):
    """Ouvre un fichier JSON et renvoie son contenu (liste ou dictionnaire)."""
    if not os.path.exists(chemin):
        raise FileNotFoundError("Fichier introuvable : " + chemin)
    with open(chemin, "r", encoding="utf-8") as fichier:
        try:
            return json.load(fichier)
        except json.JSONDecodeError:
            raise ValueError("JSON mal écrit dans le fichier : " + chemin)


def load_config(chemin):
    """Charge config.json et vérifie qu'il contient tout ce qu'il faut."""
    config = lire_json(chemin)
    if type(config) != dict or "paths" not in config or "detection" not in config:
        raise ValueError("config.json doit contenir les parties 'paths' et 'detection'")

    for cle in CHEMINS_OBLIGATOIRES:
        if cle not in config["paths"]:
            raise ValueError("Chemin absent de config.json : paths." + cle)
    if type(config["paths"]["ssh_logs"]) != list:
        raise ValueError("Dans config.json, paths.ssh_logs doit être une liste, ex. [\"data/ssh_logs.txt\"]")

    for regle in ["R1", "R2"]:
        if regle not in config["detection"]:
            raise ValueError("Règle absente de config.json : " + regle)
        for cle in ["failures", "window_minutes"]:
            valeur = config["detection"][regle].get(cle)
            if type(valeur) != int or valeur < 1:
                raise ValueError("Dans config.json, " + regle + "." + cle
                                 + " doit être un nombre entier supérieur ou égal à 1")
    return config


def ip_valide(ip):
    """Renvoie True si ip est une adresse IPv4 correcte, par exemple 192.0.2.10."""
    if type(ip) != str:
        return False
    morceaux = ip.split(".")
    if len(morceaux) != 4:
        return False
    for morceau in morceaux:
        if not morceau.isdecimal():   # isdecimal : uniquement des chiffres 0 à 9
            return False
        if int(morceau) > 255:
            return False
    return True


def verifier_service(service):
    """Renvoie la liste des problèmes d'un service (liste vide = service correct)."""
    if type(service) != dict:
        return ["service mal écrit (ce n'est pas un objet JSON)"]
    problemes = []
    if "name" not in service:
        problemes.append("service sans nom")
    port = service.get("port")
    if type(port) != int or port < 1 or port > 65535:
        problemes.append("port invalide (doit être entre 1 et 65535) : " + str(port))
    delai = service.get("timeout_seconds")
    if type(delai) not in [int, float] or delai <= 0:
        problemes.append("délai maximal invalide : " + str(delai))
    return problemes


def verifier_machine(machine):
    """Renvoie la liste des problèmes d'une machine (liste vide = machine correcte)."""
    if type(machine) != dict:
        return ["enregistrement mal écrit (ce n'est pas un objet JSON)"]

    problemes = []
    for champ in CHAMPS_MACHINE:
        if champ not in machine:
            problemes.append("champ manquant : " + champ)
    if len(problemes) > 0:
        return problemes   # inutile de continuer, il manque des champs

    if type(machine["id"]) != str or machine["id"] == "":
        problemes.append("identifiant vide")
    if not ip_valide(machine["ipv4"]):
        problemes.append("adresse IP invalide : " + str(machine["ipv4"]))
    if machine["environment"] not in ENVIRONNEMENTS:
        problemes.append("environnement inconnu : " + str(machine["environment"]))
    if type(machine["services"]) != list:
        problemes.append("services doit être une liste")
    else:
        for service in machine["services"]:
            problemes = problemes + verifier_service(service)
    return problemes


def valider_inventaire(donnees):
    """Trie les machines : renvoie (machines correctes, liste des anomalies)."""
    if type(donnees) != list:
        raise ValueError("L'inventaire doit être une liste de machines [ ... ]")

    machines = []
    anomalies = []
    ids_deja_vus = []
    numero = 0
    for machine in donnees:
        numero = numero + 1
        problemes = verifier_machine(machine)
        if len(problemes) == 0 and machine["id"] in ids_deja_vus:
            problemes.append("identifiant en double : " + machine["id"])

        if len(problemes) == 0:
            machines.append(machine)
            ids_deja_vus.append(machine["id"])
        else:
            identifiant = "?"
            if type(machine) == dict and "id" in machine:
                identifiant = str(machine["id"])
            for probleme in problemes:
                anomalies.append({"numero": numero, "id": identifiant, "probleme": probleme})
    return machines, anomalies


def load_inventory(chemin):
    """Lit le fichier d'inventaire et renvoie (machines correctes, anomalies)."""
    donnees = lire_json(chemin)
    return valider_inventaire(donnees)


def filter_by_environment(machines, environnement):
    """Renvoie seulement les machines de l'environnement demandé."""
    if environnement not in ENVIRONNEMENTS:
        raise ValueError("Environnement inconnu : " + environnement + " (choisir production ou test)")
    resultat = []
    for machine in machines:
        if machine["environment"] == environnement:
            resultat.append(machine)
    return resultat
