"""Tests de Walid : supervision simulée."""
import unittest

from src.supervision import load_scenarios, pourcentage_disponible, run_simulation

MACHINES = [
    {"id": "m1", "name": "Machine 1", "ipv4": "192.0.2.1", "environment": "production",
     "services": [{"name": "HTTP", "port": 80, "timeout_seconds": 2},
                  {"name": "SSH", "port": 22, "timeout_seconds": 2}]},
    {"id": "m2", "name": "Machine 2", "ipv4": "192.0.2.2", "environment": "test",
     "services": [{"name": "SMTP", "port": 25, "timeout_seconds": 2}]},
]


def scenario(machine_id, port, statut):
    return {"date": "2026-11-23T10:00:00", "machine_id": machine_id, "port": port, "status": statut}


class TestSupervision(unittest.TestCase):

    def test_up_associe_a_la_bonne_machine(self):
        resultat = run_simulation(MACHINES, [scenario("m1", 80, "UP")])
        ligne = resultat["results"][0]
        self.assertEqual(ligne["machine_id"], "m1")
        self.assertEqual(ligne["service"], "HTTP")
        self.assertEqual(ligne["status"], "UP")

    def test_down_et_error_comptes(self):
        resultat = run_simulation(MACHINES, [scenario("m1", 80, "UP"), scenario("m1", 22, "DOWN"),
                                             scenario("m2", 25, "ERROR")])
        self.assertEqual(resultat["by_machine"]["m1"], {"UP": 1, "DOWN": 1, "ERROR": 0})
        self.assertEqual(resultat["global"]["total"], 3)

    def test_machine_inconnue_signalee_sans_tout_arreter(self):
        resultat = run_simulation(MACHINES, [scenario("fantome", 80, "UP"), scenario("m1", 80, "UP")])
        self.assertEqual(len(resultat["anomalies"]), 1)
        self.assertEqual(resultat["global"]["UP"], 1)   # le 2e scénario est bien traité

    def test_port_et_statut_inconnus(self):
        resultat = run_simulation(MACHINES, [scenario("m1", 8443, "UP"), scenario("m1", 80, "PEUT-ETRE")])
        self.assertEqual(len(resultat["anomalies"]), 2)

    def test_aucun_scenario_pas_de_division_par_zero(self):
        resultat = run_simulation(MACHINES, [])
        self.assertEqual(resultat["global"]["total"], 0)
        self.assertEqual(pourcentage_disponible(resultat["global"]), 0.0)

    def test_fichier_absent(self):
        with self.assertRaises(FileNotFoundError):
            load_scenarios("tests/donnees/fichier_qui_n_existe_pas.json")


if __name__ == "__main__":
    unittest.main()
