import json, os, urllib.request
BASE_URL = os.environ.get("TRACEGUARD_ORACLE_BASE_URL", "https://api.example.com")
def get_features() -> dict:
    req = urllib.request.Request(f"{BASE_URL}/v1/features", method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        assert isinstance(data["flags"], dict)
        return data["flags"]
if __name__ == "__main__":
    get_features()
