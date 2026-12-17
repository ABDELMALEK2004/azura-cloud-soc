# Architecture

```mermaid
flowchart LR
  subgraph VPC["soclab-vpc 10.0.0.0/16"]
    B["soclab-bastion<br/>10.0.1.0/24 (public, EIP)"]
    T["soclab-target<br/>10.0.4.0/24 (privé, sans Internet)"]
    A["soclab-attacker<br/>10.0.8.0/24"]
    B -- SSH --> T
  end
  Admin((Admin /32)) -- SSH --> B
  VPC -- VPC Flow Logs --> CWL[(CloudWatch Logs)]
  API[[API AWS]] -- CloudTrail multi-région, KMS --> S3[(S3 trail)]
  API -- CloudTrail --> CWL
  S3 --> ATH[Athena hunting]
  CWL --> MF[Metric filters CIS] --> ALM[Alarmes] --> SNS
  GD[GuardDuty<br/>S3 + Runtime] --> EB{EventBridge}
  API -- events temps réel --> EB
  EB --> L[Lambda alert-formatter<br/>MITRE + sévérité] --> SNS[SNS chiffré] --> Mail((Analyste SOC))
  GD --> SH[Security Hub<br/>CIS 3.0 + FSBP]
```

## Choix de conception

| Domaine | Choix | Raison |
|---|---|---|
| Collecte | CloudTrail multi-région + data events S3, VPC Flow Logs (60 s) | Couverture API + réseau |
| Intégrité | Validation des fichiers CloudTrail, versioning S3, KMS avec rotation | Preuves exploitables |
| Détection managée | GuardDuty (S3 data events, Runtime Monitoring) | Threat intel AWS + ML, Extended Threat Detection |
| Détection custom | EventBridge sur appels API sensibles, metric filters CIS 4.x | Latence < 1 min, indépendante de GuardDuty |
| Conformité | Security Hub CIS AWS 3.0 + FSBP | Posture continue |
| Notification | Lambda de normalisation → SNS | Alerte lisible, mappée MITRE ATT&CK |
| Hunting | Athena (partition projection) + Logs Insights | Investigation à moindre coût |
| Durcissement | IMDSv2, EBS chiffré, SG par défaut vide, sous-réseau privé sans route Internet | Réduction de surface |
