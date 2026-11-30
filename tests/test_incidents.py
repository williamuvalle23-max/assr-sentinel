"""Tests de William : alertes, incidents et sauvegarde."""
import os
import unittest

from src.incidents import (add_new_alerts, create_incident_from_alert, get_incident,
                           load_incidents, save_incidents, update_incident_status)

FICHIER_TEST = "tests/donnees/incidents_test.json"


def alerte():
    """Une alerte comme celles que renvoie logs.py."""
    return {"dedupe_key": "R1|203.0.113.20|2026-11-23 10:02:00", "rule": "R1",
            "date": "2026-11-23 10:06:45", "ip": "203.0.113.20", "severity": "HIGH",
            "description": "5 échecs de connexion"}


class TestIncidents(unittest.TestCase):

    def setUp(self):
        # Avant chaque test : une alerte sauvegardée et un incident créé à partir d'elle
        self.alertes = []
        add_new_alerts([alerte()], self.alertes)
        self.incidents = []
        create_incident_from_alert("AL-0001", self.alertes, self.incidents)

    def test_alerte_ajoutee_une_seule_fois(self):
        nouvelles = add_new_alerts([alerte()], self.alertes)   # 2e analyse des mêmes logs
        self.assertEqual(nouvelles, [])
        self.assertEqual(len(self.alertes), 1)

    def test_incident_cree_a_partir_d_une_alerte(self):
        incident = self.incidents[0]
        self.assertEqual(incident["id"], "INC-0001")
        self.assertEqual(incident["status"], "OPEN")
        self.assertEqual(incident["ip"], "203.0.113.20")

    def test_pas_deux_incidents_pour_la_meme_alerte(self):
        with self.assertRaises(ValueError):
            create_incident_from_alert("AL-0001", self.alertes, self.incidents)
        self.assertEqual(len(self.incidents), 1)

    def test_transitions_autorisees(self):
        date_creation = self.incidents[0]["date_created"]
        update_incident_status(self.incidents, "INC-0001", "IN_PROGRESS")
        incident = update_incident_status(self.incidents, "INC-0001", "RESOLVED")
        self.assertEqual(incident["status"], "RESOLVED")
        self.assertEqual(incident["date_created"], date_creation)   # la date de création ne bouge pas
        self.assertEqual(len(incident["history"]), 3)              # OPEN, IN_PROGRESS, RESOLVED

    def test_transitions_interdites(self):
        with self.assertRaises(ValueError):
            update_incident_status(self.incidents, "INC-0001", "RESOLVED")   # saute une étape
        with self.assertRaises(ValueError):
            update_incident_status(self.incidents, "INC-0001", "FERME")      # statut qui n'existe pas
        self.assertEqual(self.incidents[0]["status"], "OPEN")               # rien n'a changé

    def test_identifiants_inconnus(self):
        with self.assertRaises(ValueError):
            get_incident(self.incidents, "INC-9999")
        with self.assertRaises(ValueError):
            create_incident_from_alert("AL-9999", self.alertes, self.incidents)
        self.assertEqual(len(self.incidents), 1)   # aucun incident créé en plus

    def test_pas_d_identifiant_en_double(self):
        # On simule un incident supprimé à la main : il ne reste que INC-0002
        self.incidents[0]["id"] = "INC-0002"
        alerte2 = alerte()
        alerte2["dedupe_key"] = "R1|198.51.100.77|2026-11-23 11:00:00"
        add_new_alerts([alerte2], self.alertes)
        incident = create_incident_from_alert("AL-0002", self.alertes, self.incidents)
        self.assertEqual(incident["id"], "INC-0003")   # et pas INC-0002 une 2e fois

    def test_sauvegarde_puis_rechargement(self):
        save_incidents(self.incidents, FICHIER_TEST)
        recharges = load_incidents(FICHIER_TEST)      # comme après un redémarrage
        self.assertEqual(recharges, self.incidents)
        os.remove(FICHIER_TEST)                        # on nettoie

    def test_fichier_absent_donne_liste_vide(self):
        self.assertEqual(load_incidents("tests/donnees/pas_encore_cree.json"), [])

    def test_fichier_abime_refuse(self):
        with self.assertRaises(ValueError):
            load_incidents("tests/donnees/invalide.json")


if __name__ == "__main__":
    unittest.main()
