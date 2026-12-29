import os
import time
import requests

WEBHOOK_URL = os.getenv("WEBHOOK_URL", "http://localhost:8080/")
WEBHOOK_TOKEN = os.getenv("WEBHOOK_TOKEN", "")

SCENARIOS = {
    "S1": [("Notice", "Unexpected outbound connection")],
    "S2": [("Warning", "Unexpected outbound connection")] * 2,
    "S3": [("Error", "Read sensitive file untrusted")],
    "S4": [("Critical", "Terminal shell in container")],
}


def run_simulation(scenario_name: str, pod: str = "billing-api"):
    events = SCENARIOS.get(scenario_name, [])
    headers = {"X-Webhook-Token": WEBHOOK_TOKEN} if WEBHOOK_TOKEN else {}

    for prio, rule in events:
        payload = {
            "priority": prio,
            "rule": rule,
            "output_fields": {
                "k8s.pod.name": pod,
                "k8s.ns.name": "prod-apps",
            },
        }
        try:
            resp = requests.post(WEBHOOK_URL, json=payload, headers=headers, timeout=5)
            print(f"[{scenario_name}] Sent {rule} ({prio}) -> HTTP {resp.status_code}")
        except requests.RequestException as exc:
            print(f"[{scenario_name}] Failed to send {rule} ({prio}): {exc}")
        time.sleep(0.5)


if __name__ == "__main__":
    for sc in ["S1", "S2", "S3", "S4"]:
        run_simulation(sc)
