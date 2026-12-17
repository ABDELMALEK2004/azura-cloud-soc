"""Envoie des événements synthétiques directement à la Lambda (aucune modification de ressources).

Usage : python3 validation/send_test_events.py [--function soclab-alert-formatter]
"""
import argparse
import json
import pathlib

import boto3

HERE = pathlib.Path(__file__).parent / "events"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--function", default="soclab-alert-formatter")
    ap.add_argument("--region", default="eu-north-1")
    args = ap.parse_args()
    client = boto3.client("lambda", region_name=args.region)
    for f in sorted(HERE.glob("*.json")):
        resp = client.invoke(FunctionName=args.function, Payload=f.read_bytes())
        print(f"{f.name}: {json.loads(resp['Payload'].read())}")


if __name__ == "__main__":
    main()
