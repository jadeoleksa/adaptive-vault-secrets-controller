# Adaptive Vault Secrets Controller

**Read in:** [English](#english) | [Українська](#українська)

---

## English

A DevSecOps Proof of Concept (v1.1) for real-time adaptive lifetime management (TTL) and automated revocation of dynamic HashiCorp Vault secrets driven by Linux kernel runtime security events (eBPF / Falco).

Built as a clean, reproducible repository based on the Master's thesis research (Dnipro University of Technology, 2026).

### Key Idea

Static secrets and fixed Vault TTLs do not react when a container is compromised. This controller closes the loop without modifying microservice code:

1. **Falco (`modern-ebpf`)** detects anomalous syscalls (`execve`, `openat`, outbound `connect`) and sends JSON webhooks.
2. **Risk Engine** aggregates events inside a sliding window ($\Delta t = 300\text{ s}$) with exponential decay ($\lambda = 0.01\text{ s}^{-1}$) to compute an integral risk score $R(c, t) \in [0; 1]$.
3. **Vault Connector** non-linearly reduces the lease TTL ($\alpha = 2.0$, $TTL_{\min} = 300\text{ s}$) in the `DEGRADED` state, or calls `PUT /v1/sys/leases/revoke` when $R(c, t) \ge R_{\text{crit}} = 0.8$.
4. **Kubernetes Remediator** labels the pod `security-status=compromised` so a `NetworkPolicy` blocks Ingress/Egress while preserving the pod for forensics.

### Key Results (Thesis Benchmark & Simulation)

* **Exposure window reduction:** 20–92% across attack scenarios S2–S4 (40.5–88.7% on average across 20,000 runs).
* **End-to-End isolation latency:** 101 ms avg (180 ms p95).
* **Overhead:** ~17% additional Vault lease-renewal requests; `< 2.5%` CPU for Falco `modern-ebpf`.

### Repository Structure

```text
adaptive-vault-secrets-controller/
├── README.md
├── .gitignore
├── controller/
│   ├── controller.py          # Adaptive risk controller (DRY_RUN=true by default)
│   ├── requirements.txt
│   └── tests/
│       └── test_risk_engine.py
├── simulator/
│   └── simulator.py           # Scenario generator (S1–S4)
├── deploy/
│   ├── falco_rules.local.yaml
│   ├── falco-values.yaml
│   ├── isolate-compromised.yaml
│   └── controller-rbac.yaml
└── docs/
    ├── ARCHITECTURE.md
    └── LIMITATIONS.md
```

### Quick Start (Safe Local / Dry-Run Mode)

```bash
# 1. Install dependencies
pip install -r controller/requirements.txt

# 2. Run unit tests
pytest controller/tests/test_risk_engine.py

# 3. Start the controller in safe audit-only mode
export DRY_RUN=true
export VAULT_URL=[http://127.0.0.1:8200](http://127.0.0.1:8200)
export VAULT_TOKEN=dev-token
python controller/controller.py

# 4. In another terminal, simulate scenarios S1–S4
python simulator/simulator.py
```

### Safety & Production Notes

* `DRY_RUN=true` is enabled by default so you can run a 14-day audit-only baseline before enforcing revocations.
* See [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) for candid notes on false positives, active DB sessions (`pg_terminate_backend`), post-revoke token scope, and mTLS.
* See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the mathematical model and component flow.

---

## Українська

DevSecOps Proof of Concept (v1.1) для адаптивного керування часом життя (TTL) та автоматичного відкликання динамічних секретів HashiCorp Vault у реальному часі на основі подій безпеки середовища виконання ядра Linux (eBPF / Falco).

Репозиторій зібрано як чисту, відтворювану інженерну реалізацію за матеріалами магістерської роботи (НТУ «Дніпровська політехніка», 2026).

### Основна ідея

Статичні секрети та фіксований TTL у Vault не реагують на компрометацію контейнера. Контролер замикає контур зворотного зв’язку без модифікації коду мікросервісів:

1. **Falco (`modern-ebpf`)** фіксує аномальні системні виклики (`execve`, `openat`, нетипові `connect`) та надсилає JSON через Webhook.
2. **Risk Engine** агрегує події у ковзному вікні ($\Delta t = 300\text{ с}$) з експоненційним згасанням ($\lambda = 0.01\text{ с}^{-1}$) і обчислює інтегральний ризик $R(c, t) \in [0; 1]$.
3. **Vault Connector** нелінійно скорочує TTL оренди ($\alpha = 2.0$, $TTL_{\min} = 300\text{ с}$) у стані `DEGRADED` або викликає `PUT /v1/sys/leases/revoke`, коли $R(c, t) \ge R_{\text{crit}} = 0.8$.
4. **Kubernetes Remediator** додає поду мітку `security-status=compromised`, яка активує `NetworkPolicy` (блокування Ingress/Egress), залишаючи под у пам’яті для форензики.

### Ключові результати (стенд та імітація з диплома)

* **Скорочення вікна експозиції:** 20–92% у сценаріях S2–S4 (40,5–88,7% у середньому за 20 000 прогонів).
* **Затримка повної ізоляції (E2E):** 101 мс у середньому (180 мс на 95-му перцентилі).
* **Накладні витрати:** ~17% додаткових запитів на оновлення оренд до Vault; `< 2,5%` CPU для Falco `modern-ebpf`.

### Структура репозиторію

```text
adaptive-vault-secrets-controller/
├── README.md
├── .gitignore
├── controller/
│   ├── controller.py          # Адаптивний контролер ризику (DRY_RUN=true за замовчуванням)
│   ├── requirements.txt
│   └── tests/
│       └── test_risk_engine.py
├── simulator/
│   └── simulator.py           # Генератор сценаріїв (S1–S4)
├── deploy/
│   ├── falco_rules.local.yaml
│   ├── falco-values.yaml
│   ├── isolate-compromised.yaml
│   └── controller-rbac.yaml
└── docs/
    ├── ARCHITECTURE.md
    └── LIMITATIONS.md
```

### Швидкий старт (безпечний режим Dry-Run)

```bash
# 1. Встановлення залежностей
pip install -r controller/requirements.txt

# 2. Запуск модульних тестів
pytest controller/tests/test_risk_engine.py

# 3. Запуск контролера в режимі аудиту (без реального revoke/isolation)
export DRY_RUN=true
export VAULT_URL=[http://127.0.0.1:8200](http://127.0.0.1:8200)
export VAULT_TOKEN=dev-token
python controller/controller.py

# 4. В іншому терміналі — запуск симулятора сценаріїв S1–S4
python simulator/simulator.py
```

### Обмеження та продакшн-нюанси

* Режим `DRY_RUN=true` увімкнено за замовчуванням (рекомендовано 14 днів спостереження перед примусовою ізоляцією).
* Чесний розбір обмежень (false positives, активні сесії БД, права токенів після revoke, mTLS) винесено у [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).
* Деталі архітектури та формул — у [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
