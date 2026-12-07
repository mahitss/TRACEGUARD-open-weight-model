import httpx

def list_users(tid: str):
    r = httpx.get("/v1/users", params={"tenant_id": tid})
    return r.json()
