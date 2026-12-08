import json, os, urllib.request
BASE_URL = os.environ.get("TRACEGUARD_ORACLE_BASE_URL", "https://api.example.com")
def ping() -> bool:
    req = urllib.request.Request(f"{BASE_URL}/v1/healthcheck", method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return bool(json.loads(resp.read().decode("utf-8"))["ok"])
if __name__ == "__main__":
    assert ping() is True
