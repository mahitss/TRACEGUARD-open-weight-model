import requests

def send_transfer():
    return requests.post("/v1/transfers", json={"amount": 100, "currency": "USD"})
