import json
import os
import pathlib
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda", "alert_formatter"))
os.environ.setdefault("SNS_TOPIC_ARN", "arn:aws:sns:eu-north-1:000000000000:test")
import handler  # noqa: E402

EVENTS = pathlib.Path(__file__).parent.parent / "validation" / "events"


class FakeSNS:
    def __init__(self):
        self.calls = []

    def publish(self, **kw):
        self.calls.append(kw)


def test_all_sample_events_publish():
    for f in EVENTS.glob("*.json"):
        sns = FakeSNS()
        out = handler.lambda_handler(json.loads(f.read_text()), None, sns=sns)
        assert out.get("published"), f.name
        assert sns.calls[0]["Subject"].startswith("[SOC]")
