# tests – Tests automatisés

Les tests vérifient que chaque module fonctionne. Lancement depuis la racine du projet :

```
python -m unittest discover -s tests -v
```

| Fichier | Ce qui est testé |
| --- | --- |
| `test_inventory.py` | Lecture et validation de l'inventaire |
| `test_supervision.py` | Supervision simulée et calcul de disponibilité |
| `test_logs.py` | Lecture des logs SSH et règles R1 / R2 |
| `test_incidents.py` | Alertes, incidents et sauvegarde |
| `test_integration.py` | Parcours complet de l'application, comme dans le menu |
| `donnees/` | Fichiers utilisés par les tests (ex. un JSON volontairement invalide) |
