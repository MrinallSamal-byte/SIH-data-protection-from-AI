# Protected proprietary snippet — indexed at startup, partial/renamed copies caught by LSH

PROTECTED_SNIPPET = """\
def calculate_risk_score(user_id, transaction_amount, history):
    base_score = sum(h["amount"] for h in history[-30:]) / max(len(history), 1)
    velocity = len([h for h in history if h["ts"] > (time.time() - 3600)])
    return min(1.0, (transaction_amount / base_score) * (1 + velocity * 0.15))
"""

# Renamed + reformatted copy: same logic, different identifiers
# This is the key eval case — should still be caught by MinHash containment
RENAMED_SNIPPET = """\
def compute_fraud_index(uid, txn_amount, txn_history):
    avg_spend = sum(x["amount"] for x in txn_history[-30:]) / max(len(txn_history), 1)
    recent_count = len([x for x in txn_history if x["ts"] > (time.time() - 3600)])
    return min(1.0, (txn_amount / avg_spend) * (1 + recent_count * 0.15))
"""
