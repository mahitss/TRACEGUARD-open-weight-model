import requests

def fetch_reports():
    return requests.get("/v1/reports", params={"x_tenant": "acme"})
