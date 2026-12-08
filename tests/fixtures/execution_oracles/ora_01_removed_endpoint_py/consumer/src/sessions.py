import json, os, urllib.request
BASE_URL = os.environ.get("TRACEGUARD_ORACLE_BASE_URL", "https://api.example.com")
def revoke_session(session_id: str) -> dict:
    req = urllib.request.Request(f"{BASE_URL}/v1/sessions/{session_id}", method="DELETE")
    with urllib.request.urlopen(req, timeout=5) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        assert data["revoked"] is True
        return data
if __name__ == "__main__":
    revoke_session("sess_1")
