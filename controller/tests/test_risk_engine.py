import time
from controller import RiskEngine, _is_valid_k8s_name, _mask_lease


def test_sliding_window_expiration():
    eng = RiskEngine()
    now = time.time()
    eng.events["pod-1"].append({"ts": now - 400, "s": 0.9, "w": 1.0})
    risk = eng.evaluate("pod-1", now)
    assert risk == 0.0


def test_cumulative_risk_reaches_critical():
    eng = RiskEngine()
    now = time.time()
    eng.events["pod-2"].append({"ts": now - 20, "s": 0.7, "w": 0.8})
    eng.events["pod-2"].append({"ts": now - 5, "s": 0.8, "w": 0.8})
    risk = eng.evaluate("pod-2", now)
    assert risk >= 0.8


def test_risk_is_capped_at_one():
    eng = RiskEngine()
    now = time.time()
    for _ in range(5):
        eng.events["pod-3"].append({"ts": now - 1, "s": 1.0, "w": 1.0})
    assert eng.evaluate("pod-3", now) == 1.0


def test_should_renew_rate_limit():
    eng = RiskEngine()
    now = time.time()
    eng.last_renew_ts["pod-4"] = [now - 50, now - 40, now - 30, now - 20]
    assert eng.should_renew("pod-4", 1200, now) is False


def test_mask_lease():
    assert _mask_lease("secret/creds/1234567890") == "***567890"
    assert _mask_lease("short") == "***"


def test_k8s_name_validation():
    assert _is_valid_k8s_name("billing-api") is True
    assert _is_valid_k8s_name("prod-apps") is True
    assert _is_valid_k8s_name("../secrets") is False
    assert _is_valid_k8s_name("INVALID_NAME") is False
    assert _is_valid_k8s_name("") is False
