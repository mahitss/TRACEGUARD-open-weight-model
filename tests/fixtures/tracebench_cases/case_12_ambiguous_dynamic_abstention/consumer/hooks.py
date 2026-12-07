import requests

def register_hook(build_url, target):
    return requests.post(build_url(target), json={"callback_url": target})
