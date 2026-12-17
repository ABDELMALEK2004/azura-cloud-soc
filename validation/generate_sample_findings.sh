#!/usr/bin/env bash
# Génère des findings d'EXEMPLE GuardDuty (API officielle AWS, aucune activité réelle).
# Permet de vérifier toute la chaîne GuardDuty -> EventBridge -> Lambda -> SNS.
set -euo pipefail
cd "$(dirname "$0")/../terraform"
DETECTOR=$(terraform output -raw guardduty_detector_id)
aws guardduty create-sample-findings --region "${AWS_REGION:-eu-north-1}" \
  --detector-id "$DETECTOR" \
  --finding-types \
    "Recon:IAMUser/MaliciousIPCaller" \
    "UnauthorizedAccess:EC2/SSHBruteForce" \
    "Policy:S3/BucketBlockPublicAccessDisabled" \
    "PrivilegeEscalation:IAMUser/AnomalousBehavior"
echo "Findings d'exemple créés (préfixés [SAMPLE]). Vérifiez votre boîte mail SNS dans ~5 min."
