# Architecture & Mathematical Model / Архітектура та математична модель

**Read in:** [English](#english) | [Українська](#українська)

---

## English

### 1. Control-Loop Pipeline

```text
[ Linux Kernel / syscalls ]
            │
            ▼  (eBPF ring buffer, ~12 ms)
[ Falco (modern-ebpf) ]
            │
            ▼  (HTTP Webhook JSON, ~8 ms)
[ Adaptive Risk Controller ] ──► Prometheus /metrics
            │               │
            │               ├──► R(c, t) < 0.8  → PUT /v1/sys/leases/renew (TTL_new)
            │               └──► R(c, t) >= 0.8 → PUT /v1/sys/leases/revoke (TTL = 0)
            ▼
[ Kubernetes API Server ]
            └──► PATCH pod label: security-status=compromised
            └──► NetworkPolicy (Deny all Ingress/Egress, keep pod for forensics)
