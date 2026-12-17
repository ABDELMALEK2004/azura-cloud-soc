"""Formate les événements GuardDuty / CloudTrail en alertes SOC lisibles et les publie sur SNS."""
import json
import os

import boto3

SEVERITY_LABELS = [(7.0, "CRITIQUE/HAUTE"), (4.0, "MOYENNE"), (0.0, "BASSE")]

MITRE_HINTS = {
    "Recon": "TA0007 Discovery",
    "PenTest": "TA0007 Discovery",
    "UnauthorizedAccess": "TA0001 Initial Access",
    "Policy:S3": "TA0010 Exfiltration (exposition)",
    "Exfiltration": "TA0010 Exfiltration",
    "PrivilegeEscalation": "TA0004 Privilege Escalation",
    "Persistence": "TA0003 Persistence",
    "CryptoCurrency": "TA0040 Impact",
    "AttackSequence": "Séquence multi-tactiques",
    "Stealth": "TA0005 Defense Evasion",
}

CLOUDTRAIL_RULES = {
    "PutBucketPolicy": ("MOYENNE", "Policy S3 modifiée — vérifier l'exposition publique", "TA0010"),
    "PutBucketAcl": ("MOYENNE", "ACL S3 modifiée", "TA0010"),
    "DeletePublicAccessBlock": ("HAUTE", "Block Public Access supprimé sur un bucket", "TA0005"),
    "PutPublicAccessBlock": ("BASSE", "Block Public Access modifié", "TA0005"),
    "AttachUserPolicy": ("HAUTE", "Policy attachée à un utilisateur (escalade possible)", "TA0004"),
    "PutUserPolicy": ("HAUTE", "Policy inline ajoutée à un utilisateur", "TA0004"),
    "AttachRolePolicy": ("HAUTE", "Policy attachée à un rôle", "TA0004"),
    "CreateAccessKey": ("MOYENNE", "Nouvelle clé d'accès créée (persistance possible)", "TA0003"),
    "CreatePolicyVersion": ("HAUTE", "Nouvelle version de policy (escalade possible)", "TA0004"),
    "AddUserToGroup": ("MOYENNE", "Utilisateur ajouté à un groupe", "TA0004"),
    "UpdateAssumeRolePolicy": ("HAUTE", "Trust policy de rôle modifiée", "TA0004"),
}

ADMIN_POLICY_MARKERS = ("AdministratorAccess", "IAMFullAccess", "PowerUserAccess")


def severity_label(score: float) -> str:
    for threshold, label in SEVERITY_LABELS:
        if score >= threshold:
            return label
    return "BASSE"


def mitre_for(finding_type: str) -> str:
    for prefix, tactic in MITRE_HINTS.items():
        if prefix in finding_type:
            return tactic
    return "N/A"


def format_guardduty(event: dict) -> dict:
    d = event["detail"]
    score = float(d.get("severity", 0))
    resource = d.get("resource", {})
    rtype = resource.get("resourceType", "?")
    target = (
        resource.get("instanceDetails", {}).get("instanceId")
        or resource.get("accessKeyDetails", {}).get("userName")
        or ", ".join(b.get("name", "?") for b in resource.get("s3BucketDetails", []) or [])
        or "?"
    )
    action = d.get("service", {}).get("action", {})
    remote_ip = None
    for key in ("awsApiCallAction", "networkConnectionAction", "portProbeAction"):
        if key in action:
            info = action[key].get("remoteIpDetails") or (
                action[key].get("portProbeDetails", [{}])[0].get("remoteIpDetails") if key == "portProbeAction" else None
            )
            if info:
                remote_ip = info.get("ipAddressV4")
                break
    return {
        "source": "GuardDuty",
        "severity": severity_label(score),
        "score": score,
        "title": d.get("title", d.get("type")),
        "type": d.get("type"),
        "mitre": mitre_for(d.get("type", "")),
        "resource": f"{rtype}: {target}",
        "remote_ip": remote_ip,
        "region": d.get("region", event.get("region")),
        "account": d.get("accountId", event.get("account")),
        "id": d.get("id"),
        "count": d.get("service", {}).get("count", 1),
    }


def format_cloudtrail(event: dict) -> dict:
    d = event["detail"]
    name = d.get("eventName", "?")
    sev, title, tactic = CLOUDTRAIL_RULES.get(name, ("BASSE", name, "N/A"))
    params = d.get("requestParameters") or {}
    if name == "AttachUserPolicy" and any(m in str(params.get("policyArn", "")) for m in ADMIN_POLICY_MARKERS):
        sev, title = "CRITIQUE/HAUTE", "Policy d'administration attachée à un utilisateur"
    if name == "PutBucketPolicy" and '"Principal":"*"' in json.dumps(params.get("bucketPolicy", {})).replace(" ", ""):
        sev, title = "CRITIQUE/HAUTE", "Bucket S3 rendu public (Principal *)"
    return {
        "source": "CloudTrail/EventBridge",
        "severity": sev,
        "score": None,
        "title": title,
        "type": name,
        "mitre": tactic,
        "resource": params.get("bucketName") or params.get("userName") or params.get("roleName") or "?",
        "remote_ip": d.get("sourceIPAddress"),
        "region": d.get("awsRegion", event.get("region")),
        "account": event.get("account"),
        "id": d.get("eventID"),
        "actor": (d.get("userIdentity") or {}).get("arn"),
        "error": d.get("errorCode"),
    }


def normalize(event: dict) -> dict:
    if event.get("source") == "aws.guardduty":
        return format_guardduty(event)
    return format_cloudtrail(event)


def render(alert: dict) -> tuple[str, str]:
    subject = f"[SOC][{alert['severity']}] {alert['title']}"[:100]
    lines = [f"{k:>10}: {v}" for k, v in alert.items() if v not in (None, "")]
    lines.append("")
    lines.append("Playbook : docs/runbook.md — section correspondant au type d'alerte.")
    return subject, "\n".join(lines)


def lambda_handler(event, _context, sns=None):
    alert = normalize(event)
    if alert["source"] == "CloudTrail/EventBridge" and alert.get("error"):
        return {"skipped": True, "reason": "appel échoué", "alert": alert}
    if alert["score"] is not None and alert["score"] < float(os.environ.get("MIN_SEVERITY", "0")):
        return {"skipped": True, "reason": "sévérité", "alert": alert}
    subject, body = render(alert)
    sns = sns or boto3.client("sns")
    sns.publish(TopicArn=os.environ["SNS_TOPIC_ARN"], Subject=subject, Message=body)
    print(json.dumps(alert))
    return {"published": True, "alert": alert}
