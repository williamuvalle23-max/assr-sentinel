"""Tests de Tom : analyse des logs SSH et règles R1 / R2."""
import unittest

from src.logs import analyser_lignes, parse_log_line

SEUILS = {"R1": {"failures": 5, "window_minutes": 10},
          "R2": {"failures": 3, "window_minutes": 10}}


def ligne(heure, evenement, compte, ip):
    """Fabrique une ligne au format simple, ex. ligne("10:00:00", "FAILED", "admin", "203.0.113.1")"""
    return "2026-11-23 " + heure + ";" + evenement + ";" + compte + ";" + ip


def regles(lignes):
    """Analyse les lignes et renvoie la liste des règles déclenchées, ex. ["R1"]."""
    resultat = analyser_lignes(lignes, SEUILS, 2026)
    liste = []
    for alerte in resultat["alerts"]:
        liste.append(alerte["rule"])
    return liste


# 5 échecs de la même IP, une minute d'écart : de 10:00 à 10:04
CINQ_ECHECS = []
for minute in range(5):
    CINQ_ECHECS.append(ligne("10:0" + str(minute) + ":00", "FAILED", "admin", "203.0.113.1"))


class TestLecture(unittest.TestCase):

    def test_echec_format_sshd(self):
        texte = "Nov 23 10:02:00 srv-web-01 sshd[2110]: Failed password for admin from 203.0.113.20 port 51234 ssh2"
        evenement = parse_log_line(texte, 2026)
        self.assertEqual(evenement["account"], "admin")
        self.assertEqual(evenement["ip"], "203.0.113.20")
        self.assertEqual(evenement["event"], "FAILED")
        self.assertEqual(str(evenement["date"]), "2026-11-23 10:02:00")

    def test_reussite_format_simple(self):
        evenement = parse_log_line("2026-11-23 11:05:00;SUCCESS;alice;198.51.100.77", 2026)
        self.assertEqual(evenement["event"], "SUCCESS")
        self.assertEqual(evenement["account"], "alice")

    def test_utilisateur_invalide(self):
        texte = "Nov 23 10:05:30 srv sshd[1]: Failed password for invalid user oracle from 203.0.113.20 port 5 ssh2"
        self.assertEqual(parse_log_line(texte, 2026)["account"], "oracle")

    def test_lignes_malformees(self):
        self.assertIsNone(parse_log_line("ligne totalement illisible ###", 2026))
        self.assertIsNone(parse_log_line("Nov 31 25:61:00 srv sshd[1]: Failed password for a from 1.2.3.4 port 1 ssh2", 2026))
        self.assertIsNone(parse_log_line(ligne("10:00:00", "FAILED", "admin", "999.1.1.1"), 2026))


class TestDetection(unittest.TestCase):

    def test_fichier_vide(self):
        resultat = analyser_lignes([], SEUILS, 2026)
        self.assertEqual(resultat["events"], [])
        self.assertEqual(resultat["alerts"], [])

    def test_ligne_malformee_comptee(self):
        resultat = analyser_lignes(["n'importe quoi", CINQ_ECHECS[0]], SEUILS, 2026)
        self.assertEqual(len(resultat["unrecognized"]), 1)
        self.assertEqual(len(resultat["events"]), 1)

    def test_r1_seuil_exact_et_seuil_moins_un(self):
        self.assertEqual(regles(CINQ_ECHECS), ["R1"])      # 5 échecs : alerte
        self.assertEqual(regles(CINQ_ECHECS[:4]), [])      # 4 échecs : pas d'alerte

    def test_r1_une_rafale_une_seule_alerte(self):
        # 6 échecs à la suite (10:00 à 10:05) : une seule alerte, pas deux
        six_echecs = CINQ_ECHECS + [ligne("10:05:00", "FAILED", "admin", "203.0.113.1")]
        self.assertEqual(regles(six_echecs), ["R1"])

    def test_r1_hors_fenetre(self):
        # 5 échecs de 10:00 à 10:12 : 12 minutes, c'est plus que la fenêtre de 10 minutes
        lignes = []
        for heure in ["10:00:00", "10:03:00", "10:06:00", "10:09:00", "10:12:00"]:
            lignes.append(ligne(heure, "FAILED", "admin", "203.0.113.1"))
        self.assertEqual(regles(lignes), [])

    def test_r1_pile_sur_la_fenetre(self):
        # 5 échecs de 10:00 à 10:10 : exactement 10 minutes, l'alerte doit partir
        lignes = []
        for heure in ["10:00:00", "10:03:00", "10:05:00", "10:08:00", "10:10:00"]:
            lignes.append(ligne(heure, "FAILED", "admin", "203.0.113.1"))
        self.assertEqual(regles(lignes), ["R1"])

    def test_ordre_du_fichier_sans_importance(self):
        melange = [CINQ_ECHECS[3], CINQ_ECHECS[0], CINQ_ECHECS[4], CINQ_ECHECS[2], CINQ_ECHECS[1]]
        self.assertEqual(regles(melange), ["R1"])
        # 10:30 écrit en premier dans le fichier, puis 10:00 à 10:03 :
        # une fois triés, les 5 échecs s'étalent sur 30 minutes -> pas d'alerte
        lignes = [ligne("10:30:00", "FAILED", "admin", "203.0.113.1")] + CINQ_ECHECS[:4]
        self.assertEqual(regles(lignes), [])

    def test_r2_reussite_apres_echecs(self):
        lignes = CINQ_ECHECS[:3] + [ligne("10:05:00", "SUCCESS", "admin", "203.0.113.1")]
        self.assertEqual(regles(lignes), ["R2"])

    def test_r2_contre_exemples(self):
        trois_echecs = CINQ_ECHECS[:3]
        # autre compte : pas d'alerte
        self.assertEqual(regles(trois_echecs + [ligne("10:05:00", "SUCCESS", "bob", "203.0.113.1")]), [])
        # autre IP : pas d'alerte
        self.assertEqual(regles(trois_echecs + [ligne("10:05:00", "SUCCESS", "admin", "203.0.113.2")]), [])
        # réussite 30 minutes plus tard : hors fenêtre
        self.assertEqual(regles(trois_echecs + [ligne("10:30:00", "SUCCESS", "admin", "203.0.113.1")]), [])

    def test_ligne_en_double_comptee_une_fois(self):
        resultat = analyser_lignes([CINQ_ECHECS[0], CINQ_ECHECS[0]], SEUILS, 2026)
        self.assertEqual(len(resultat["events"]), 1)
        self.assertEqual(resultat["duplicates"], 1)

    def test_seuil_change_dans_la_configuration(self):
        seuils = {"R1": {"failures": 6, "window_minutes": 10},
                  "R2": {"failures": 3, "window_minutes": 10}}
        resultat = analyser_lignes(CINQ_ECHECS, seuils, 2026)
        self.assertEqual(resultat["alerts"], [])   # il faut maintenant 6 échecs


if __name__ == "__main__":
    unittest.main()
