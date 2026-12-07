import requests

def ship_now():
    return requests.post("/v1/shipments", json={"tier": "overnight"})
