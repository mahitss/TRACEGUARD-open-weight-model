import json, os, urllib.request
BASE_URL = os.environ.get("TRACEGUARD_ORACLE_BASE_URL", "https://api.example.com")
def read_metrics() -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}/v1/metrics",
        method="GET",
        headers={"Authorization": "Bearer tg-token"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))
if __name__ == "__main__":
    read_metrics()
