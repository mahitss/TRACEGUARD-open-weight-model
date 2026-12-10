import requests

# legacy_score was removed from dashboard
DOC_NOTE = "legacy_score"

def poll():
    raw = requests.get("/v1/metrics").json()
    return raw["active_count"]
