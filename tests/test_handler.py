import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda", "alert_formatter"))
os.environ.setdefault("SNS_TOPIC_ARN", "arn:aws:sns:eu-north-1:000000000000:test")
os.environ.setdefault("MIN_SEVERITY", "4")

import handler  # noqa: E402


class FakeSNS:
    def __init__(self):
        self.calls = []

    def publish(self, **kw):
        self.calls.append(kw)


def gd_event(severity, ftype="Recon:IAMUser/MaliciousIPCaller"):
    return {
        "source": "aws.guardduty",
        "account": "000000000000",
        "region": "eu-north-1",
        "detail": {
            "id": "abc",
            "type": ftype,
            "title": "Test finding",
            "severity": severity,
            "resource": {"resourceType": "AccessKey", "accessKeyDetails": {"userName": "soclab-test-user"}},
            "service": {"count": 3, "action": {"awsApiCallAction": {"remoteIpDetails": {"ipAddressV4": "198.51.100.7"}}}},
        },
    }


def test_guardduty_high_published():
    sns = FakeSNS()
    out = handler.lambda_handler(gd_event(8.0, "PrivilegeEscalation:IAMUser/AnomalousBehavior"), None, sns=sns)
    assert out["published"]
    assert "CRITIQUE/HAUTE" in sns.calls[0]["Subject"]
    assert out["alert"]["mitre"].startswith("TA0004")
    assert out["alert"]["remote_ip"] == "198.51.100.7"


def test_guardduty_low_skipped():
    sns = FakeSNS()
    out = handler.lambda_handler(gd_event(2.0), None, sns=sns)
    assert out["skipped"] and not sns.calls


def test_cloudtrail_admin_policy_is_critical():
    ev = {
        "source": "aws.iam",
        "account": "000000000000",
        "detail": {
            "eventName": "AttachUserPolicy",
            "eventID": "e1",
            "sourceIPAddress": "198.51.100.9",
            "userIdentity": {"arn": "arn:aws:iam::000000000000:user/soclab-test-user"},
            "requestParameters": {"userName": "soclab-test-user", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        },
    }
    sns = FakeSNS()
    out = handler.lambda_handler(ev, None, sns=sns)
    assert out["alert"]["severity"] == "CRITIQUE/HAUTE"
    assert out["alert"]["mitre"] == "TA0004"


def test_cloudtrail_failed_call_skipped():
    ev = {"source": "aws.s3", "detail": {"eventName": "PutBucketPolicy", "errorCode": "AccessDenied", "requestParameters": {}}}
    out = handler.lambda_handler(ev, None, sns=FakeSNS())
    assert out["skipped"]


def test_public_bucket_policy_detected():
    ev = {
        "source": "aws.s3",
        "detail": {
            "eventName": "PutBucketPolicy",
            "requestParameters": {"bucketName": "b", "bucketPolicy": {"Statement": [{"Principal": "*", "Effect": "Allow"}]}},
        },
    }
    out = handler.lambda_handler(ev, None, sns=FakeSNS())
    assert out["alert"]["severity"] == "CRITIQUE/HAUTE"
