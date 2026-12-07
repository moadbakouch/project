# Plan : 24 nouvelles fonctionnalités SecuBank / SecuMon-IA

Ce plan couvre les 24 fonctionnalités retenues après la campagne de tests. Chaque
fonctionnalité est livrée de bout en bout : logique, API, écran, test automatique.

## Règles communes

- Interface et messages en français ; valeurs techniques (statuts, codes) en anglais dans le code.
- Données de TEST uniquement. Aucune nouvelle dépendance sauf nécessité réelle.
- Rien de simulé « pour l'affichage » : chaque contrôle est réellement exécuté et testé.
- `Réinitialiser` remet aussi à zéro l'état des nouvelles fonctionnalités.
- Un fichier de tests par lot : `tests/test_feat_<lot>.py`.

## Architecture d'extension

Quatre lots, un module d'extension par lot, branchés par deux points d'accroche :

| Lot | Module | Accroche état | Accroche API |
|---|---|---|---|
| A. Banque client | `bankapp/features_customer.py` | `attach(state)` | `register(app, state, deps)` |
| B. Paiements et passerelle | `bankapp/features_payments.py` | idem | idem |
| C. IA antifraude | `bankapp/features_fraud.py` | idem | idem |
| D. Opérations de sécurité | `bankapp/features_soc.py` | idem | idem |

`attach` est appelé à la fin de `DemoState._build_runtime()` (donc à chaque reset) ;
`register` est appelé dans `create_app()` avant le montage de l'interface.

## Lot A : banque client

| N° | Fonctionnalité | Conception | Écran | Test |
|---|---|---|---|---|
| 1 | Connexion à deux facteurs | TOTP RFC 6238 (HMAC-SHA1, 30 s), activable par le client ; la connexion renvoie un défi tant que le code n'est pas validé ; codes de secours | Sécurité, Connexion | code bon / faux / rejoué |
| 2 | Appareils de confiance | Identifiant d'appareil par navigateur ; notification à la première connexion d'un nouvel appareil ; liste et révocation | Sécurité | nouvel appareil notifié, révocation |
| 3 | Cartes virtuelles à usage unique | Numéro valide (Luhn) lié à la carte réelle, plafond propre, un seul paiement en ligne puis invalidée ; tokenisée comme une carte réelle | Carte | 1er paiement accepté, 2e refusé, refusée en magasin |
| 4 | 3-D Secure | Paiement en ligne au-dessus d'un seuil : mis en attente, confirmation dans l'application, expiration à 2 minutes | Payer, Notifications | confirmé / refusé / expiré |
| 5 | Contrôles par catégorie et par pays | Liste de catégories (MCC) et de pays bloqués par carte, vérifiée par la banque émettrice (code 57) | Carte | catégorie bloquée, pays bloqué |
| 6 | Bénéficiaires | Ajout par IBAN (contrôle modulo 97), délai de sécurité avant le premier virement, suppression | Virement | IBAN invalide, délai, virement après délai |
| 7 | Virements programmés et permanents | Date d'exécution, fréquence (une fois, hebdomadaire, mensuelle), moteur d'exécution, annulation | Virement | exécution à l'échéance, solde insuffisant |
| 8 | Relevé PDF et export CSV | Relevé mensuel généré côté serveur ; CSV séparateur `;` | Comptes | fichier valide, montants cohérents |
| 9 | Avis de voyage | Pays + dates ; pendant le voyage, le pays n'est pas « nouveau » pour l'IA et les contrôles pays sont levés | Carte | paiement à l'étranger avec et sans avis |
| 10 | Suivi des contestations | Dossier de contestation avec étapes datées (signalé, carte bloquée, remboursé, clos par l'analyste) | Notifications / Comptes | cycle complet |

## Lot B : paiements et passerelle

| N° | Fonctionnalité | Conception | Écran | Test |
|---|---|---|---|---|
| 11 | Annulations et remboursements | Messages ISO 8583 0400/0410 scellés, rapprochés de l'autorisation d'origine (terminal, STAN, date) ; recrédit du compte ; une seule annulation par paiement | Payer (annuler), Comptes | annulation, double annulation refusée, montant recrédité |
| 12 | Parcours distributeur | Retrait, consultation de solde (code de traitement 31), carte avalée après 3 codes PIN erronés | Payer (GAB) | retrait, solde, carte retenue |
| 13 | Révocation de certificats | Liste de révocation tenue par l'autorité, vérifiée à la poignée de main en plus de la quarantaine ; publication et révocation depuis la console | Infrastructure | certificat révoqué refusé |
| 14 | Rotation des clés | Nouvelles TAK/TPK générées dans le HSM, injectées dans le terminal, KCV vérifiés, anciennes clés détruites ; journal de cérémonie | Infrastructure | ancien sceau refusé, nouveau accepté |
| 15 | Cryptogramme EMV (ARQC) | Clé de carte dérivée de la clé maître émetteur, compteur ATC, ARQC en DE55 vérifié par la banque ; une piste clonée n'a pas de cryptogramme valide | Trace, scénario | ARQC valide, rejoué, absent |

## Lot C : IA antifraude

| N° | Fonctionnalité | Conception | Écran | Test |
|---|---|---|---|---|
| 16 | Boucle de retour | Verdicts analyste et réponses client deviennent des étiquettes ; réentraînement à la demande sur monde synthétique + étiquettes ; comparaison avant / après, promotion explicite | Modèles | étiquettes collectées, modèle réentraîné |
| 17 | Suivi de dérive | PSI des scores et des principales features entre référence d'entraînement et trafic récent ; alerte IDS au-dessus du seuil | Modèles | dérive injectée détectée |
| 18 | Seuils réglables | Modification des trois seuils avec aperçu : combien de paiements passés changeraient de décision ; journalisée | Modèles | aperçu exact, application |
| 19 | Scores de risque commerçant et terminal | Taux de refus, de revue et de fraude confirmée par commerçant et par terminal, classement | Modèles | score monte après fraudes |
| 20 | Mode ombre | Modèle candidat évalué en parallèle, sans effet sur la décision ; taux d'accord et écarts | Modèles | décisions ombre enregistrées, aucune influence |

## Lot D : opérations de sécurité

| N° | Fonctionnalité | Conception | Écran | Test |
|---|---|---|---|---|
| 21 | Gestion des dossiers | Incidents regroupant alertes et dossiers de revue : assignation, commentaires, escalade, chronologie | Incidents | cycle de vie complet |
| 22 | Rôles et piste d'audit | Rôles analyste, responsable SOC, auditeur (lecture seule) ; chaque action console est tracée avec son auteur | Audit | auditeur refusé en écriture, trace complète |
| 23 | Export SIEM et notifications | Envoi des alertes en syslog (RFC 5424, UDP) et webhook JSON signé (HMAC) ; boîte d'envoi consultable | Intégrations | message reçu par un récepteur local, signature valide |
| 24 | Tableaux de bord | Séries temporelles : attaques par heure, délai d'acquittement, montants protégés et perdus | Tableau de bord | agrégats exacts |

## Ordre et validation

1. Points d'accroche et modules vides (fait avant les lots).
2. Les quatre lots en parallèle, chacun avec ses tests.
3. Intégration : suite complète `pytest`, construction de l'interface, parcours de bout en bout
   sur le serveur réel (chaque nouvelle route, chaque rôle).
4. Mise à jour de la documentation.
