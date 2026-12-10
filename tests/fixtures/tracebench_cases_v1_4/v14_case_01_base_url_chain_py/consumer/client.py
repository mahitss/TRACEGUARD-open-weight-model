import requests

BASE = "https://api.example.com"
PREFIX = "/v1"
ENDPOINT = PREFIX + "/shipments"
URL = f"{BASE}{ENDPOINT}"

def create_shipment(weight: float):
    return requests.post(URL, json={"weight": weight}).json()
