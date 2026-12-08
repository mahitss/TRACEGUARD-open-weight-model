import json, os, urllib.request
BASE_URL = os.environ.get("TRACEGUARD_ORACLE_BASE_URL", "https://api.example.com")
def revoke_session(session_id: str) -> dict:
    req = urllib.request.Request(
        f"{BASE_URL}/v1/sessions/revoke",
        method="POST",
        data=json.dumps({"session_id": session_id}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))
if __name__ == "__main__":
    revoke_session("sess_1")
