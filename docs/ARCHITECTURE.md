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
```

### 2. Risk Evaluation Model

For container $c$ at time $t$, events inside the sliding window $\Delta t = 300\text{ s}$ are aggregated with exponential decay ($\lambda = 0.01\text{ s}^{-1}$, half-life $T_{1/2} \approx 69.3\text{ s}$):

$$R(c, t) = \min\left(1.0,\; \sum_{e_i \in E(c, \Delta t)} w_i \cdot s_i \cdot e^{-\lambda(t - t_i)}\right)$$

Where:
* $s_i \in [0; 1]$ is the base severity mapped from Falco event priority.
* $w_i > 0$ is the rule weight.

### 3. Adaptive TTL & State Machine

When $R(c, t) < R_{\text{crit}}$ ($0.8$), the secret lease TTL shrinks non-linearly ($\alpha = 2.0$, $TTL_{\text{base}} = 3600\text{ s}$, $TTL_{\min} = 300\text{ s}$):

$$TTL(c, t) = \max\left(TTL_{\min},\; TTL_{\text{base}} \cdot \left(1 - R(c, t)^{\alpha}\right)\right)$$

| State | Condition | Action |
| :--- | :--- | :--- |
| **ACTIVE** | $R(c, t) < 0.2$ | Keep base TTL (3600 s) |
| **DEGRADED** | $0.2 \le R(c, t) < 0.8$ | Renew lease with shortened TTL (rate-limited: $\le 4$ req/min/pod, hysteresis $\ge 10$ or $15\text{ s}$) |
| **REVOKED** | $R(c, t) \ge 0.8$ | Revoke lease immediately & apply `security-status=compromised` label |
| **RECOVERED** | No new events for $\Delta t$ | Decay returns risk to `ACTIVE` zone |

### 4. Security Invariants

* **Bounded risk:** $0 \le R(c, t) \le 1$.
* **Graceful degradation:** In `DEGRADED` state, $TTL \ge TTL_{\min} = 300\text{ s}$ so active atomic transactions can finish.
* **Forensic preservation:** Compromised pods are network-isolated rather than deleted immediately.

---

## Українська

### 1. Конвеєр зворотного зв’язку

```text
[ Ядро Linux / системні виклики ]
            │
            ▼  (eBPF ring buffer, ~12 мс)
[ Falco (modern-ebpf) ]
            │
            ▼  (HTTP Webhook JSON, ~8 мс)
[ Адаптивний контролер ризику ] ──► Prometheus /metrics
            │               │
            │               ├──► R(c, t) < 0.8  → PUT /v1/sys/leases/renew (TTL_new)
            │               └──► R(c, t) >= 0.8 → PUT /v1/sys/leases/revoke (TTL = 0)
            ▼
[ Kubernetes API Server ]
            └──► PATCH мітки пода: security-status=compromised
            └──► NetworkPolicy (блокування Ingress/Egress, збереження для форензики)
```

### 2. Модель оцінювання інтегрального ризику

Для контейнера $c$ у момент часу $t$ події в ковзному вікні $\Delta t = 300\text{ с}$ агрегуються з експоненційним згасанням ($\lambda = 0.01\text{ с}^{-1}$, період напіврозпаду $T_{1/2} \approx 69{,}3\text{ с}$):

$$R(c, t) = \min\left(1.0,\; \sum_{e_i \in E(c, \Delta t)} w_i \cdot s_i \cdot e^{-\lambda(t - t_i)}\right)$$

Де:
* $s_i \in [0; 1]$ — базова критичність події за пріоритетом Falco.
* $w_i > 0$ — ваговий коефіцієнт правила.

### 3. Адаптивний TTL та автомат станів

Коли $R(c, t) < R_{\text{crit}}$ ($0.8$), час життя оренди скорочується нелінійно ($\alpha = 2.0$, $TTL_{\text{base}} = 3600\text{ с}$, $TTL_{\min} = 300\text{ с}$):

$$TTL(c, t) = \max\left(TTL_{\min},\; TTL_{\text{base}} \cdot \left(1 - R(c, t)^{\alpha}\right)\right)$$

| Стан | Умова | Дія контролера |
| :--- | :--- | :--- |
| **ACTIVE** | $R(c, t) < 0.2$ | Базовий TTL (3600 с) |
| **DEGRADED** | $0.2 \le R(c, t) < 0.8$ | Скорочення TTL через renew (ліміт $\le 4$ запити/хв/под, гістерезис $\ge 10$ або $15\text{ с}$) |
| **REVOKED** | $R(c, t) \ge 0.8$ | Негайний revoke оренди та мітка `security-status=compromised` |
| **RECOVERED** | Немає подій протягом $\Delta t$ | Згасання повертає ризик у зону `ACTIVE` |

### 4. Інваріанти безпеки

* **Обмеженість ризику:** $0 \le R(c, t) \le 1$.
* **Плавна деградація:** у стані `DEGRADED` $TTL \ge TTL_{\min} = 300\text{ с}$, щоб активні транзакції встигли завершитися.
* **Збереження для форензики:** скомпрометований под ізолюється мережево замість миттєвого видалення.
