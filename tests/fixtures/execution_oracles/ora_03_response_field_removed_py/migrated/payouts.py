import json, os, urllib.request
BASE_URL = os.environ.get("TRACEGUARD_ORACLE_BASE_URL", "https://api.example.com")
def check_payout(payout_id: str) -> str:
    req = urllib.request.Request(f"{BASE_URL}/v1/payouts/{payout_id}", method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return str(data.get("status_reason", data["state"]))
if __name__ == "__main__":
    check_payout("po_1")
