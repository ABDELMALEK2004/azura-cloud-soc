# Détection des menaces cloud avec un SIEM cloud-native (AWS)

Projet de stage — **Azura Groupe, Agadir** · Abdelmalek ELMANSOURI · ENSIASD (Cybersécurité et Confiance Numérique)

Lab SOC entièrement en Infrastructure-as-Code : collecte (CloudTrail, VPC Flow Logs), détection (GuardDuty, Security Hub, règles EventBridge et alarmes CIS), alerte enrichie MITRE ATT&CK (Lambda → SNS) et hunting (Athena, Logs Insights).

![CI](https://github.com/ABDELMALEK2004/azura-cloud-soc/actions/workflows/ci.yml/badge.svg)

## Architecture
Voir [docs/architecture.md](docs/architecture.md) (diagramme Mermaid rendu par GitHub).

## Contenu
```
terraform/            Infrastructure (VPC 3 sous-réseaux, EC2 durcies, CloudTrail, Flow Logs,
                      GuardDuty, Security Hub, EventBridge, Lambda, SNS, alarmes CIS, dashboard)
lambda/               Normalisation des alertes (sévérité, MITRE, IP, ressource)
detection/            Requêtes Athena & Logs Insights, matrice de détection
validation/           Findings d'exemple GuardDuty + événements de test synthétiques
docs/                 Architecture, runbook SOC, résultats
tests/                Tests unitaires (pytest)
```

## Déploiement

Prérequis : Terraform ≥ 1.6, AWS CLI v2 configurée, Python 3.12.

```bash
cp terraform/terraform.tfvars.example terraform/terraform.tfvars   # renseigner admin_cidr, clé SSH, e-mail
make init plan apply
# Confirmer l'abonnement SNS reçu par e-mail
```

Valider la chaîne de détection sans générer d'activité réelle :
```bash
make test               # tests unitaires
make sample-findings    # findings [SAMPLE] GuardDuty -> e-mail en ~5 min
make test-events        # événements synthétiques envoyés à la Lambda
```

Nettoyage : `make destroy` (désactiver aussi Security Hub si souhaité).

## Coût estimé
~ 15-25 USD/mois si laissé allumé (3 × t3.micro, GuardDuty, Security Hub, logs). Pensez à `make destroy` après les démonstrations.

## Sécurité du dépôt
- Aucun identifiant ni ID de compte en dur ; `*.tfvars` et l'état Terraform sont ignorés par git.
- Le secret de l'utilisateur de test est une sortie `sensitive`.

## Licence
MIT
