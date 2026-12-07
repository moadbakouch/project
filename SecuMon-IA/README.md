# SecuMon-IA

Plateforme de sécurisation de la monétique par intelligence artificielle.

Conception d'une plateforme de cybersécurité pour les échanges monétiques ISO 8583 :
protection du canal, détection d'intrusions et de fraudes par intelligence artificielle.

> Projet académique (PFA, EMSI). Données synthétiques et publiques uniquement.

## SecuBank : banc d'essai de la plateforme

Une banque de démonstration (interface type application bancaire, téléphone et ordinateur)
branchée sur la vraie passerelle SecuMon-IA, pour tester et simuler les fonctions de sécurité :

- côté client : comptes, paiement par carte avec le détail des 13 contrôles de la passerelle,
  contrôles de carte, virements avec code à usage unique, demande de confirmation au client en cas de doute ;
- côté analyste : laboratoire de 22 attaques réellement exécutées, fil d'événements en direct,
  alertes de l'IDS, file de revue, terminaux et clés, fiche des modèles IA, journal inviolable.

```bash
./scripts/run_bankapp.sh            # puis ouvrir http://localhost:8000
./scripts/run_bankapp.sh --host 0.0.0.0   # accessible depuis un téléphone du même Wi-Fi
python -m pytest                    # 160 tests
```

Ni Redis ni SoftHSM2 ne sont nécessaires pour la démonstration (store en mémoire et HSM
logiciel de démonstration). Les modèles IA de la démonstration sont entraînés au premier
démarrage sur un monde synthétique ; `SECUMON_MODELS=ibm` utilise ceux des notebooks s'ils
sont présents dans `data/processed/models/`.

Explications détaillées, en langage simple : [howthisworks.md](howthisworks.md).
