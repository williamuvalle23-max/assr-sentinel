"""Test d'Owenn : le parcours complet, comme dans le menu,
sur les données de démonstration du dossier data/."""
import csv
import json
import os
import unittest

from src import incidents as inc
from src.inventory import load_config, load_inventory
from src.logs import analyze_logs
from src.rapports import build_console_summary, export_security_json, export_supervision_csv
from src.supervision import load_scenarios, run_simulation

DOSSIER_SORTIE = "tests/donnees/sortie"


class TestIntegration(unittest.TestCase):

    def setUp(self):
        self.config = load_config("config.json")

    def test_parcours_complet(self):
        chemins = self.config["paths"]
        # 1. inventaire  2. supervision  3. logs  4. incidents  5. rapports
        machines, anomalies = load_inventory(chemins["inventory"])
        supervision = run_simulation(machines, load_scenarios(chemins["scenarios"]))
        analyse = analyze_logs(chemins["ssh_logs"], self.config["detection"], 2026)
        alertes = []
        incidents = []
        inc.add_new_alerts(analyse["alerts"], alertes)
        inc.create_incident_from_alert("AL-0001", alertes, incidents)

        chemin_csv = os.path.join(DOSSIER_SORTIE, "supervision.csv")
        chemin_json = os.path.join(DOSSIER_SORTIE, "security_report.json")
        export_supervision_csv(supervision["results"], chemin_csv)
        export_security_json(alertes, incidents, chemin_json)

        # Les chiffres attendus avec les données de data/
        self.assertEqual(len(machines), 5)
        self.assertEqual(len(anomalies), 4)
        self.assertEqual(supervision["global"]["total"], 9)
        self.assertEqual(len(alertes), 3)

        # Le CSV a une ligne d'en-tête + 9 lignes
        with open(chemin_csv, "r", encoding="utf-8") as fichier:
            lignes = list(csv.reader(fichier, delimiter=";"))
        self.assertEqual(len(lignes), 10)
        # et chaque ligne est bien découpée en 7 colonnes (séparateur ;)
        self.assertEqual(lignes[0], ["date", "machine_id", "machine_name", "ipv4", "service", "port", "status"])

        # Le JSON se relit et son résumé est juste
        with open(chemin_json, "r", encoding="utf-8") as fichier:
            rapport = json.load(fichier)
        self.assertEqual(rapport["summary"], {"alerts": 3, "incidents": 1, "open_incidents": 1})

        texte = build_console_summary(supervision, analyse, incidents, anomalies)
        self.assertIn("203.0.113.20", texte)

        os.remove(chemin_csv)
        os.remove(chemin_json)

    def test_deux_analyses_sans_doublon(self):
        chemins = self.config["paths"]
        alertes = []
        for fois in range(2):   # on analyse 2 fois les mêmes logs
            analyse = analyze_logs(chemins["ssh_logs"], self.config["detection"], 2026)
            inc.add_new_alerts(analyse["alerts"], alertes)
        self.assertEqual(len(alertes), 3)

    def test_configuration_absente(self):
        with self.assertRaises(FileNotFoundError):
            load_config("tests/donnees/config_qui_n_existe_pas.json")

    def test_resume_avant_toute_analyse(self):
        texte = build_console_summary(None, None, [], [])
        self.assertIn("pas encore lancée", texte)


if __name__ == "__main__":
    unittest.main()
