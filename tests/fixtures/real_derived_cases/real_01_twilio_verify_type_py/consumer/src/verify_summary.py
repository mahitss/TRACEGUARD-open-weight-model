import requests

def fetch_conversion_rate(channel: str) -> float:
    resp = requests.get(
        "https://verify.twilio.com/v2/Attempts/Summary",
        params={"Channel": channel},
        timeout=10,
    )
    data = resp.json()
    return float(data["conversion_rate_percentage"])
