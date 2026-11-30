"""Tests de Wissam : inventaire et configuration.
Lancer depuis le dossier du projet : python -m unittest discover -s tests -v
"""
import unittest

from src.inventory import (filter_by_environment, ip_valide, load_inventory,
                           valider_inventaire)


def machine(identifiant, ip="192.0.2.10", environnement="production", port=22):
    """Fabrique une machine correcte. On change un seul champ pour créer une erreur."""
    return {"id": identifiant, "name": "Machine " + identifiant, "ipv4": ip,
            "environment": environnement,
            "services": [{"name": "SSH", "port": port, "timeout_seconds": 2}]}


class TestInventaire(unittest.TestCase):

    def test_inventaire_correct(self):
        machines, anomalies = valider_inventaire([machine("a"), machine("b")])
        self.assertEqual(len(machines), 2)
        self.assertEqual(anomalies, [])

    def test_ip_invalide_rejetee_sans_perdre_les_autres(self):
        machines, anomalies = valider_inventaire([machine("a"), machine("b", ip="192.0.2.999"), machine("c")])
        self.assertEqual(len(machines), 2)           # a et c sont gardées
        self.assertEqual(len(anomalies), 1)          # b est rejetée
        self.assertEqual(anomalies[0]["id"], "b")

    def test_identifiant_en_double(self):
        machines, anomalies = valider_inventaire([machine("a"), machine("a")])
        self.assertEqual(len(machines), 1)
        self.assertIn("double", anomalies[0]["probleme"])

    def test_ports_limites(self):
        # 1 et 65535 sont acceptés, 0 et 70000 sont refusés
        donnees = [machine("a", port=1), machine("b", port=65535), machine("c", port=0), machine("d", port=70000)]
        machines, anomalies = valider_inventaire(donnees)
        self.assertEqual(len(machines), 2)
        self.assertEqual(len(anomalies), 2)

    def test_champ_manquant(self):
        incomplete = machine("a")
        del incomplete["environment"]
        machines, anomalies = valider_inventaire([incomplete])
        self.assertEqual(machines, [])
        self.assertEqual(anomalies[0]["probleme"], "champ manquant : environment")

    def test_inventaire_vide(self):
        self.assertEqual(valider_inventaire([]), ([], []))

    def test_adresses_ip(self):
        self.assertTrue(ip_valide("192.168.1.1"))
        self.assertFalse(ip_valide("192.168.1"))
        self.assertFalse(ip_valide("192.168.1.256"))
        self.assertFalse(ip_valide("abc.1.1.1"))

    def test_filtre_par_environnement(self):
        machines = [machine("a", environnement="production"), machine("b", environnement="test")]
        resultat = filter_by_environment(machines, "test")
        self.assertEqual(len(resultat), 1)
        self.assertEqual(resultat[0]["id"], "b")

    def test_fichier_absent(self):
        with self.assertRaises(FileNotFoundError):
            load_inventory("tests/donnees/fichier_qui_n_existe_pas.json")

    def test_json_invalide(self):
        with self.assertRaises(ValueError):
            load_inventory("tests/donnees/invalide.json")


if __name__ == "__main__":
    unittest.main()
