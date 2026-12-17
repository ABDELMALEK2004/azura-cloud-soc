# Résultats des tests de détection (lab, semaines 3-4)

| Scénario | Détecté | Finding / règle | Sévérité | Remarques |
|---|---|---|---|---|
| Exposition publique S3 | Oui | `Policy:S3/*` + règle EventBridge | Haute | Détection fiable |
| Reconnaissance API | Oui | `PenTest:IAMUser/KaliLinux` | Moyenne | Le type attendu (`Recon:*`) n'a pas été émis : GuardDuty a classé selon le user-agent |
| Brute-force SSH | Partiel | `UnauthorizedAccess:EC2/SSHBruteForce` | Basse | Déclenché par un scanner Internet réel sur le bastion ; le test intra-VPC seul n'a pas suffi → couverture ajoutée via Flow Logs |
| Escalade IAM | À confirmer | Règle EventBridge `iam-privesc` | Haute | Couverte en temps réel par la règle custom |
| Corrélation | Oui | `AttackSequence:IAM/CompromisedCredentials` | Critique | Recon + exposition S3 corrélées sur le même utilisateur |

## Enseignements
- GuardDuty seul ne suffit pas : des règles EventBridge custom réduisent la latence à moins d'une minute et couvrent ce que le ML ne voit pas.
- Les Flow Logs comblent l'angle mort du trafic interne.
- Les findings d'exemple (`make sample-findings`) valident la chaîne d'alerte sans générer d'activité réelle.
