# Runbook SOC

Chaque alerte SNS indique : source, sévérité, type, tactique MITRE, ressource, IP distante.

## 1. Exposition S3 (`PutBucketPolicy`, `Policy:S3/*`)
1. Confirmer : `aws s3api get-bucket-policy-status --bucket <b>` et `get-public-access-block`.
2. Contenir : `aws s3api put-public-access-block --bucket <b> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`.
3. Évaluer : Athena H4 (qui ?), data events S3 (`GetObject` anonymes pendant la fenêtre d'exposition).
4. Clore : documenter l'acteur, corriger les droits `s3:PutBucketPolicy`.

## 2. Reconnaissance API (`Recon:*`, `PenTest:*`)
1. Identifier la clé : champ `resource` ; vérifier l'IP / user-agent dans CloudTrail.
2. Si non légitime : `aws iam update-access-key --access-key-id <id> --status Inactive --user-name <u>`.
3. Athena H1/H2 sur les 24 h précédentes, chercher la suite (H3, H4).

## 3. Brute-force SSH (`UnauthorizedAccess:EC2/SSHBruteForce`)
1. Logs Insights `flowlogs_ssh_bruteforce` : source, volume, cible.
2. Si IP externe : vérifier que le SG n'autorise que `admin_cidr` ; ajouter une NACL deny temporaire.
3. Sur l'instance (SSM Session Manager) : `journalctl -u sshd | grep -i "accepted"` pour exclure une connexion réussie.

## 4. Escalade IAM (`AttachUserPolicy`, `PrivilegeEscalation:*`)
1. Athena H3 : qui a attaché quoi, depuis quelle IP.
2. Contenir : détacher la policy, désactiver les clés, ajouter une policy `Deny *` temporaire à l'identité.
3. Rechercher la persistance : `CreateAccessKey`, `CreateUser`, `CreateLoginProfile`, trust policies modifiées.

## 5. Altération des logs (`cloudtrail-tamper`)
1. `aws cloudtrail get-trail-status --name soclab-trail` ; relancer `start-logging`.
2. Traiter comme incident critique : l'attaquant tente de masquer son activité.

## Escalade
Sévérité CRITIQUE/HAUTE → notifier le RSSI dans l'heure, ouvrir un ticket d'incident, conserver les preuves (export CloudTrail, findings JSON).
