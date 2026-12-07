import requests

def get_currency(invoice_id: str) -> str:
    resp = requests.get(f"/v1/invoices/{invoice_id}")
    data = resp.json()
    return data["currency"]
