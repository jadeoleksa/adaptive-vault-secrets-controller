import time
import requests

WEBHOOK_URL = "http://localhost:8080/"

SCENARIOS = {
    "S1": [("Notice", "Unexpected outbound connection")],
    "S2": [("Warning", "Unexpected outbound connection")] * 2,
    "S3": [("Error", "Read sensitive file untrusted")],
    "S4": [("Critical", "Terminal shell in container")],
}


def run_simulation(scenario_name: str, pod: str = "billing-api"):
    events = SCENARIOS.get(scenario_name, [])
    for prio, rule in events:
        payload = {
            "priority": prio,
            "rule": rule,
            "output_fields": {
                "k8s.pod.name": pod,
                "k8s.ns.name": "prod-apps",
            },
        }
        resp = requests.post(WEBHOOK_URL, json=payload, timeout=5)
        print(f"[{scenario_name}] Sent {rule} ({prio}) -> HTTP {resp.status_code}")
        time.sleep(0.5)


if __name__ == "__main__":
    for sc in ["S1", "S2", "S3", "S4"]:
        run_simulation(sc)