import time
from controller import RiskEngine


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