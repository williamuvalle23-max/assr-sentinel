"""
ASSR Sentinel - Walid : supervision simulée des services.

Les états UP / DOWN / ERROR ne sont PAS mesurés sur le réseau :
ils sont lus dans un fichier de scénarios JSON (data/scenarios.json).
Changer de fichier de scénarios ne demande aucune modification du code.
"""

from src.inventory import lire_json

STATUTS = ["UP", "DOWN", "ERROR"]


def load_scenarios(chemin):
    """Lit le fichier de scénarios et renvoie la liste des contrôles simulés."""
    scenarios = lire_json(chemin)
    if type(scenarios) != list:
        raise ValueError("Le fichier de scénarios doit être une liste [ ... ]")
    return scenarios


def run_simulation(machines, scenarios):
    """Associe chaque scénario à une machine et un service de l'inventaire.

    Renvoie un dictionnaire :
      "results"    : la liste des contrôles valides (une ligne par scénario) ;
      "by_machine" : le bilan UP / DOWN / ERROR de chaque machine ;
      "global"     : le bilan de toutes les machines, avec le total ;
      "anomalies"  : les scénarios rejetés et la raison.
    """
    # 1. On range les machines par identifiant pour les retrouver vite
    #    ex. machines_par_id["srv-web-01"] = la machine complète
    machines_par_id = {}
    for machine in machines:
        machines_par_id[machine["id"]] = machine

    # 2. Bilans remis à zéro
    bilan_machines = {}
    for machine in machines:
        bilan_machines[machine["id"]] = {"UP": 0, "DOWN": 0, "ERROR": 0}
    bilan_global = {"UP": 0, "DOWN": 0, "ERROR": 0, "total": 0}

    resultats = []
    anomalies = []
    numero = 0
    for scenario in scenarios:
        numero = numero + 1
        if type(scenario) != dict:
            anomalies.append({"numero": numero, "probleme": "scénario mal écrit"})
            continue   # on passe au scénario suivant

        machine_id = scenario.get("machine_id")
        port = scenario.get("port")
        statut = scenario.get("status")

        if machine_id not in machines_par_id:
            anomalies.append({"numero": numero, "probleme": "machine inconnue : " + str(machine_id)})
            continue

        # On cherche le service qui a ce port sur cette machine
        machine = machines_par_id[machine_id]
        nom_service = None
        for service in machine["services"]:
            if service["port"] == port:
                nom_service = service["name"]

        if nom_service is None:
            anomalies.append({"numero": numero,
                              "probleme": "service inconnu : port " + str(port) + " sur " + machine_id})
        elif statut not in STATUTS:
            anomalies.append({"numero": numero, "probleme": "statut inconnu : " + str(statut)})
        else:
            resultats.append({
                "date": scenario.get("date", ""),
                "machine_id": machine_id,
                "machine_name": machine["name"],
                "ipv4": machine["ipv4"],
                "service": nom_service,
                "port": port,
                "status": statut,
            })
            bilan_machines[machine_id][statut] = bilan_machines[machine_id][statut] + 1
            bilan_global[statut] = bilan_global[statut] + 1
            bilan_global["total"] = bilan_global["total"] + 1

    return {"results": resultats, "by_machine": bilan_machines,
            "global": bilan_global, "anomalies": anomalies}


def pourcentage_disponible(bilan_global):
    """Pourcentage de contrôles UP. Renvoie 0 s'il n'y a aucun contrôle."""
    if bilan_global["total"] == 0:
        return 0.0   # évite la division par zéro
    return round(bilan_global["UP"] * 100 / bilan_global["total"], 1)
