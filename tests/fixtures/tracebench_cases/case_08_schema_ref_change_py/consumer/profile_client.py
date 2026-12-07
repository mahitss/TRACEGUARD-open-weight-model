import httpx

def get_email():
    data = httpx.get("/v1/profile").json()
    return data["email"]
