import httpx

def configure_address(webhook_url: str) -> dict:
    resp = httpx.post(
        "https://conversations.twilio.com/v1/Configuration/Addresses",
        data={"AutoCreation.WebhookMethod": "POST", "AutoCreation.WebhookUrl": webhook_url},
    )
    return resp.json()
