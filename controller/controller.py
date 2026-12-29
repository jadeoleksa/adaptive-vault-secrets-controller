import hmac
import json
import math
import os
import re
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, HTTPServer

import requests

VAULT_URL = os.getenv("VAULT_URL", "https://vault.security.svc:8200")
VAULT_TOKEN = os.getenv("VAULT_TOKEN", "")
VAULT_CA_PATH = os.getenv("VAULT_CA_PATH", "")
WEBHOOK_TOKEN = os.getenv("WEBHOOK_TOKEN", "")

K8S_API = os.getenv("K8S_API", "https://kubernetes.default.svc")
K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
K8S_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"

DELTA_T = float(os.getenv("MODEL_DELTA_T", "300.0"))
LAMBDA = float(os.getenv("MODEL_LAMBDA", "0.01"))
ALPHA = float(os.getenv("MODEL_ALPHA", "2.0"))
R_CRIT = float(os.getenv("MODEL_R_CRIT", "0.8"))
TTL_BASE = int(os.getenv("TTL_BASE", "3600"))
TTL_MIN = int(os.getenv("TTL_MIN", "300"))
DRY_RUN = os.getenv("DRY_RUN", "true").lower() == "true"

MAX_BODY_SIZE = 65536
K8S_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,251}[a-z0-9])?$")

PRIORITY_SCORES = {
    "Notice": 0.15,
    "Informational": 0.15,
    "Warning": 0.40,
    "Error": 0.70,
    "Critical": 0.80,
    "Alert": 0.95,
    "Emergency": 1.00,
}

RULE_WEIGHTS = {
    "Terminal shell in container": 0.80,
    "Read sensitive file untrusted": 0.70,
    "Launch Privileged Container": 1.00,
    "Unexpected outbound connection": 0.50,
}


def _mask_lease(lease_id: str) -> str:
    if len(lease_id) <= 6:
        return "***"
    return f"***{lease_id[-6:]}"


def _is_valid_k8s_name(value: str) -> bool:
    return bool(value and K8S_NAME_RE.match(value))


class RiskEngine:
    def __init__(self):
        self.events = defaultdict(list)
        self.leases = {}
        self.last_ttl = {}
        self.last_renew_ts = defaultdict(list)

    def register_lease(self, pod_id: str, lease_id: str):
        self.leases[pod_id] = lease_id

    def push_event(self, pod_id: str, rule: str, priority: str) -> float:
        now = time.time()
        s_i = PRIORITY_SCORES.get(priority, 0.30)
        w_i = RULE_WEIGHTS.get(rule, 0.40)
        self.events[pod_id].append({"ts": now, "s": s_i, "w": w_i})
        return self.evaluate(pod_id, now)

    def evaluate(self, pod_id: str, now: float) -> float:
        active = [e for e in self.events[pod_id] if (now - e["ts"]) <= DELTA_T]
        self.events[pod_id] = active
        risk = sum(e["w"] * e["s"] * math.exp(-LAMBDA * (now - e["ts"])) for e in active)
        return min(1.0, risk)

    def should_renew(self, pod_id: str, new_ttl: int, now: float) -> bool:
        recent = [t for t in self.last_renew_ts[pod_id] if (now - t) <= 60.0]
        self.last_renew_ts[pod_id] = recent
        if len(recent) >= 4:
            return False
        prev_ttl = self.last_ttl.get(pod_id, TTL_BASE)
        if prev_ttl > 0 and abs(new_ttl - prev_ttl) / prev_ttl < 0.10:
            if recent and (now - recent[-1]) < 15.0:
                return False
        return True


def apply_vault_policy(engine: RiskEngine, pod_id: str, lease_id: str, risk: float) -> int:
    now = time.time()
    headers = {"X-Vault-Token": VAULT_TOKEN}
    verify = VAULT_CA_PATH if VAULT_CA_PATH and os.path.exists(VAULT_CA_PATH) else True
    masked = _mask_lease(lease_id)

    if risk >= R_CRIT:
        if DRY_RUN:
            print(f"[DRY-RUN][VAULT] Would REVOKE lease={masked} pod={pod_id} risk={risk:.3f}")
            return 0
        try:
            resp = requests.put(
                f"{VAULT_URL}/v1/sys/leases/revoke",
                json={"lease_id": lease_id},
                headers=headers,
                timeout=5,
                verify=verify,
            )
            resp.raise_for_status()
        except requests.RequestException as exc:
            print(f"[ERROR][VAULT] Failed to revoke lease={masked} pod={pod_id}: {exc}")
        return 0

    new_ttl = max(TTL_MIN, int(TTL_BASE * (1.0 - (risk ** ALPHA))))
    if not engine.should_renew(pod_id, new_ttl, now):
        return engine.last_ttl.get(pod_id, TTL_BASE)

    if DRY_RUN:
        print(f"[DRY-RUN][VAULT] Would RENEW lease={masked} pod={pod_id} new_ttl={new_ttl}s risk={risk:.3f}")
        engine.last_ttl[pod_id] = new_ttl
        engine.last_renew_ts[pod_id].append(now)
        return new_ttl

    try:
        resp = requests.put(
            f"{VAULT_URL}/v1/sys/leases/renew",
            json={"lease_id": lease_id, "increment": new_ttl},
            headers=headers,
            timeout=5,
            verify=verify,
        )
        resp.raise_for_status()
        engine.last_ttl[pod_id] = new_ttl
        engine.last_renew_ts[pod_id].append(now)
    except requests.RequestException as exc:
        print(f"[ERROR][VAULT] Failed to renew lease={masked} pod={pod_id}: {exc}")
    return new_ttl


def isolate_kubernetes_pod(namespace: str, pod_name: str):
    if not (_is_valid_k8s_name(namespace) and _is_valid_k8s_name(pod_name)):
        print("[WARN][K8S] Rejected invalid namespace or pod name")
        return

    if DRY_RUN:
        print(f"[DRY-RUN][K8S] Would label pod={namespace}/{pod_name} security-status=compromised")
        return

    if not os.path.exists(K8S_TOKEN_PATH):
        return

    with open(K8S_TOKEN_PATH, "r", encoding="utf-8") as f:
        token = f.read().strip()

    verify = K8S_CA_PATH if os.path.exists(K8S_CA_PATH) else True
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/strategic-merge-patch+json",
    }
    patch = {"metadata": {"labels": {"security-status": "compromised"}}}
    url = f"{K8S_API}/api/v1/namespaces/{namespace}/pods/{pod_name}"
    try:
        resp = requests.patch(url, json=patch, headers=headers, timeout=5, verify=verify)
        resp.raise_for_status()
    except requests.RequestException as exc:
        print(f"[ERROR][K8S] Failed to isolate pod={namespace}/{pod_name}: {exc}")


engine = RiskEngine()


class FalcoWebhookHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if WEBHOOK_TOKEN:
            provided = self.headers.get("X-Webhook-Token", "")
            if not hmac.compare_digest(provided, WEBHOOK_TOKEN):
                self.send_response(401)
                self.end_headers()
                return

        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_response(400)
            self.end_headers()
            return

        if length <= 0 or length > MAX_BODY_SIZE:
            self.send_response(413 if length > MAX_BODY_SIZE else 400)
            self.end_headers()
            return

        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_response(400)
            self.end_headers()
            return

        fields = payload.get("output_fields", {})
        pod = str(fields.get("k8s.pod.name", "unknown-pod"))
        ns = str(fields.get("k8s.ns.name", "default"))

        risk = engine.push_event(pod, str(payload.get("rule", "")), str(payload.get("priority", "Notice")))
        lease_id = engine.leases.get(pod)
        if lease_id:
            ttl = apply_vault_policy(engine, pod, lease_id, risk)
            if ttl == 0:
                isolate_kubernetes_pod(ns, pod)
        elif risk >= R_CRIT:
            isolate_kubernetes_pod(ns, pod)

        self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    port = int(os.getenv("LISTEN_PORT", "8080"))
    print(f"[INIT] Adaptive Vault Secrets Controller listening on :{port} (DRY_RUN={DRY_RUN})")
    HTTPServer(("0.0.0.0", port), FalcoWebhookHandler).serve_forever()
