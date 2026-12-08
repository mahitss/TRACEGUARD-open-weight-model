import requests

def list_oauth_grants(token: str) -> list:
    resp = requests.get(
        "https://api.github.com/applications/grants",
        headers={"Authorization": f"Bearer {token}"},
    )
    return resp.json()
