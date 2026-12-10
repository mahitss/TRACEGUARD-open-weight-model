import requests

def enqueue():
    return requests.post("/v1/jobs", json={"priority": "legacy"})
