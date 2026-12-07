import requests

def create_charge(amount: int):
    resp = requests.post("https://api.example.com/v1/charges", json={"amount": amount})
    return resp.json()
