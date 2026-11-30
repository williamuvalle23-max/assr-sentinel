# src – Code de l'application

Les modules Python d'ASSR Sentinel, un par membre de l'équipe.

| Fichier | Rôle | Personne |
| --- | --- | --- |
| `inventory.py` | Lit `config.json` et l'inventaire des machines, rejette les machines invalides (IP, services) | Wissam |
| `supervision.py` | Supervision simulée : donne l'état UP / DOWN / ERROR de chaque service à partir des scénarios | Walid |
| `logs.py` | Lit les journaux SSH et détecte les attaques (règles R1 et R2) | Tom |
| `incidents.py` | Transforme les alertes en incidents, suit leur statut (OPEN → IN_PROGRESS → RESOLVED), sauvegarde en JSON | William |
| `rapports.py` | Produit les rapports CSV, JSON et le résumé texte | Owenn |
| `__init__.py` | Fichier vide qui fait de `src` un paquet Python | – |
