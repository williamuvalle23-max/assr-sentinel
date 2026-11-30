"""
ASSR Sentinel - Tom : analyse des journaux SSH et détection.

Étapes :
  1. lire les lignes des fichiers de logs ;
  2. transformer chaque ligne en "événement" (date, compte, ip, FAILED/SUCCESS) ;
  3. compter les échecs par IP et par compte ;
  4. appliquer les règles R1 et R2 pour créer des alertes.

Deux formats de lignes sont reconnus :
  Format 1 (auth.log) : Nov 23 10:02:00 srv-web-01 sshd[2110]: Failed password for admin from 203.0.113.20 port 51234 ssh2
  Format 2 (simple)   : 2026-11-23 10:02:00;FAILED;admin;203.0.113.20
"""

import os
from datetime import datetime, timedelta

from src.inventory import ip_valide

MOIS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}


# ---------------------------------------------------------------
# 1. Lecture d'une ligne
# ---------------------------------------------------------------

def lire_format_simple(ligne):
    """Format 2 : 2026-11-23 10:02:00;FAILED;admin;203.0.113.20"""
    morceaux = ligne.split(";")
    if len(morceaux) != 4:
        return None
    texte_date = morceaux[0].strip()
    evenement = morceaux[1].strip()
    compte = morceaux[2].strip()
    ip = morceaux[3].strip()

    if evenement != "FAILED" and evenement != "SUCCESS":
        return None
    if compte == "" or not ip_valide(ip):
        return None
    try:
        date = datetime.strptime(texte_date, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None   # date impossible, ex. 2026-02-31
    return {"date": date, "account": compte, "ip": ip, "event": evenement}


def lire_format_sshd(ligne, annee):
    """Format 1 : Nov 23 10:02:00 srv-web-01 sshd[2110]: Failed password for admin from 203.0.113.20 port 51234 ssh2
    Ce format ne contient pas l'année : on utilise celle de config.json."""
    mots = ligne.split()
    # mots[0]=mois  mots[1]=jour  mots[2]=heure  mots[3]=machine  mots[4]=sshd[..]:  mots[5]=Failed/Accepted
    if len(mots) < 10:
        return None
    if mots[0] not in MOIS or "sshd" not in mots[4]:
        return None

    if mots[5] == "Failed":
        evenement = "FAILED"
    elif mots[5] == "Accepted":
        evenement = "SUCCESS"
    else:
        return None   # autre message sshd, ex. "Connection closed"

    if "for" not in mots or "from" not in mots:
        return None
    position_for = mots.index("for")
    if position_for + 3 >= len(mots):
        return None   # ligne coupée trop tôt
    compte = mots[position_for + 1]
    if compte == "invalid":   # "for invalid user oracle from ..."
        compte = mots[position_for + 3]
    position_from = mots.index("from")
    if position_from + 1 >= len(mots):
        return None
    ip = mots[position_from + 1]
    if not ip_valide(ip):
        return None

    texte_date = str(annee) + "-" + str(MOIS[mots[0]]) + "-" + mots[1] + " " + mots[2]
    try:
        date = datetime.strptime(texte_date, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None   # date impossible, ex. Nov 31 ou 25:61:00
    return {"date": date, "account": compte, "ip": ip, "event": evenement}


def parse_log_line(ligne, annee):
    """Transforme une ligne en événement, ou renvoie None si la ligne n'est pas reconnue."""
    ligne = ligne.strip()
    if ";" in ligne:
        return lire_format_simple(ligne)
    return lire_format_sshd(ligne, annee)


# ---------------------------------------------------------------
# 2. Lecture des fichiers et statistiques
# ---------------------------------------------------------------

def lire_lignes(chemins):
    """Lit tous les fichiers de logs et renvoie la liste de leurs lignes."""
    lignes = []
    for chemin in chemins:
        if not os.path.exists(chemin):
            raise FileNotFoundError("Fichier de logs introuvable : " + chemin)
        # errors="replace" : un caractère illisible ne fait pas planter la lecture
        with open(chemin, "r", encoding="utf-8", errors="replace") as fichier:
            for ligne in fichier:
                lignes.append(ligne)
    return lignes


def date_evenement(evenement):
    """Sert au tri : renvoie la date de l'événement."""
    return evenement["date"]


def compter_echecs(evenements):
    """Compte les échecs par IP et par compte, et calcule le top 3 des IP."""
    par_ip = {}
    par_compte = {}
    for evenement in evenements:
        if evenement["event"] == "FAILED":
            ip = evenement["ip"]
            compte = evenement["account"]
            par_ip[ip] = par_ip.get(ip, 0) + 1
            par_compte[compte] = par_compte.get(compte, 0) + 1

    # Top 3 : on fait une liste de [nombre, ip] et on la trie du plus grand au plus petit
    classement = []
    for ip in par_ip:
        classement.append([par_ip[ip], ip])
    classement.sort(reverse=True)
    top3 = classement[:3]
    return par_ip, par_compte, top3


# ---------------------------------------------------------------
# 3. Règles de détection
# ---------------------------------------------------------------

def regle_r1(evenements, nb_echecs, minutes):
    """R1 : au moins nb_echecs échecs pour la même IP en moins de 'minutes' minutes."""
    fenetre = timedelta(minutes=minutes)

    # Dates des échecs, rangées par IP (les événements sont déjà triés par date)
    echecs_par_ip = {}
    for evenement in evenements:
        if evenement["event"] == "FAILED":
            ip = evenement["ip"]
            if ip not in echecs_par_ip:
                echecs_par_ip[ip] = []
            echecs_par_ip[ip].append(evenement["date"])

    alertes = []
    for ip in echecs_par_ip:
        dates = echecs_par_ip[ip]
        i = 0
        # On regarde des groupes de nb_echecs échecs qui se suivent
        while i + nb_echecs <= len(dates):
            premier = dates[i]
            dernier = dates[i + nb_echecs - 1]
            if dernier - premier <= fenetre:
                alertes.append({
                    "dedupe_key": "R1|" + ip + "|" + str(premier),
                    "rule": "R1",
                    "date": str(dernier),
                    "ip": ip,
                    "severity": "HIGH",
                    "description": str(nb_echecs) + " échecs de connexion depuis " + ip
                                   + " en moins de " + str(minutes) + " minutes",
                })
                i = i + nb_echecs   # ces échecs sont "utilisés" : pas deux alertes pour la même rafale
            else:
                i = i + 1
    return alertes


def regle_r2(evenements, nb_echecs, minutes):
    """R2 : connexion réussie après au moins nb_echecs échecs du même compte
    et de la même IP dans les 'minutes' minutes qui précèdent."""
    fenetre = timedelta(minutes=minutes)
    alertes = []
    for succes in evenements:
        if succes["event"] != "SUCCESS":
            continue
        nombre = 0
        for evenement in evenements:
            if (evenement["event"] == "FAILED"
                    and evenement["account"] == succes["account"]
                    and evenement["ip"] == succes["ip"]):
                ecart = succes["date"] - evenement["date"]
                if ecart >= timedelta(0) and ecart <= fenetre:
                    nombre = nombre + 1
        if nombre >= nb_echecs:
            alertes.append({
                "dedupe_key": "R2|" + succes["ip"] + "|" + succes["account"] + "|" + str(succes["date"]),
                "rule": "R2",
                "date": str(succes["date"]),
                "ip": succes["ip"],
                "severity": "CRITICAL",
                "description": "Connexion réussie du compte " + succes["account"] + " depuis "
                               + succes["ip"] + " après " + str(nombre) + " échecs",
            })
    return alertes


# ---------------------------------------------------------------
# 4. Analyse complète
# ---------------------------------------------------------------

def analyser_lignes(lignes, seuils, annee):
    """Analyse une liste de lignes. seuils = partie "detection" de config.json."""
    evenements = []
    non_reconnues = []
    deja_vues = set()   # set = ensemble : chercher dedans est très rapide
    doublons = 0

    for ligne in lignes:
        ligne = ligne.strip()
        if ligne == "":
            continue   # ligne vide : on l'ignore
        evenement = parse_log_line(ligne, annee)
        if evenement is None:
            non_reconnues.append(ligne)
        elif ligne in deja_vues:
            doublons = doublons + 1   # la même ligne exacte a déjà été lue
        else:
            deja_vues.add(ligne)
            evenements.append(evenement)

    # L'ordre du fichier n'est pas garanti : on trie par date
    evenements.sort(key=date_evenement)

    par_ip, par_compte, top3 = compter_echecs(evenements)
    alertes = regle_r1(evenements, seuils["R1"]["failures"], seuils["R1"]["window_minutes"])
    alertes = alertes + regle_r2(evenements, seuils["R2"]["failures"], seuils["R2"]["window_minutes"])

    return {
        "events": evenements,
        "unrecognized": non_reconnues,
        "duplicates": doublons,
        "failures_by_ip": par_ip,
        "failures_by_account": par_compte,
        "top_ips": top3,
        "alerts": alertes,
    }


def analyze_logs(chemins, seuils, annee):
    """Lit les fichiers de logs puis les analyse."""
    lignes = lire_lignes(chemins)
    return analyser_lignes(lignes, seuils, annee)
