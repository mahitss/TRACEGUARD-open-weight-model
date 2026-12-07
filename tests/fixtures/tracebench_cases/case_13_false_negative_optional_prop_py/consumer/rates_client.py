import requests

def fetch_carrier() -> str:
    data = requests.get("/v1/rates").json()
    return data["carrier_code"]
