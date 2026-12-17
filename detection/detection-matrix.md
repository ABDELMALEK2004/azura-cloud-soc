# Matrice de détection

| # | Scénario | Technique MITRE | Source | Détection | Délai typique |
|---|----------|-----------------|--------|-----------|---------------|
| 1 | Bucket S3 rendu public | T1530 / TA0010 | CloudTrail → EventBridge ; GuardDuty `Policy:S3/BucketBlockPublicAccessDisabled`, `Policy:S3/BucketAnonymousAccessGranted` | Règle `soclab-s3-public-change` + finding GD | < 1 min (EventBridge), ~5-15 min (GD) |
| 2 | Reconnaissance API | T1580 / T1526 | GuardDuty `Recon:IAMUser/*`, `PenTest:IAMUser/KaliLinux` ; Athena H1/H2 | Finding GD + hunting | ~15 min |
| 3 | Brute-force SSH | T1110 | GuardDuty `UnauthorizedAccess:EC2/SSHBruteForce` ; Flow Logs | Finding GD + requête `flowlogs_ssh_bruteforce` | variable (GD exige un volume suffisant) |
| 4 | Escalade IAM | T1098 / TA0004 | CloudTrail → EventBridge ; GuardDuty `PrivilegeEscalation:IAMUser/AnomalousBehavior` | Règle `soclab-iam-privesc` + Athena H3 | < 1 min |
| 5 | Altération des logs | T1562.008 | CloudTrail metric filter `cloudtrail-tamper` ; GuardDuty `Stealth:IAMUser/CloudTrailLoggingDisabled` | Alarme CloudWatch | < 5 min |
| 6 | Usage root | T1078.004 | Metric filter `root-usage` | Alarme CloudWatch | < 5 min |
| 7 | Séquence d'attaque | multi | GuardDuty Extended Threat Detection `AttackSequence:*` | Finding GD (Critique) | ~30 min |

Remarque issue des tests : un brute-force SSH purement intra-VPC peut ne pas déclencher GuardDuty ; les règles Flow Logs couvrent ce cas.
