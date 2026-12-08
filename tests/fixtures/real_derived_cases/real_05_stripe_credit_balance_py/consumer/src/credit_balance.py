import requests

def read_credit_summary(customer_id: str) -> dict:
    resp = requests.get(
        "https://api.stripe.com/v1/billing/credit_balance_summary",
        params={"customer": customer_id},
    )
    return resp.json()["customer"]
