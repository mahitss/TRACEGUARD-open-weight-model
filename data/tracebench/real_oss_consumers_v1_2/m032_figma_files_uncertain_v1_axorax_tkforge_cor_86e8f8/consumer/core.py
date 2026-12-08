import os
import hashlib
import requests
import threading
from utils import rgb_to_hex, get_foreground_color

HASH_IMAGES = True

def get_file(file, token):
    response = requests.get(f"https://api.figma.com/v1/files/{file}", headers={'X-FIGMA-TOKEN': token})
    
    if response.status_code == 200:
        return response.json()
    else:
        return response.status_code, response.text

downloaded_images = {}

def get_image_hash(image_content):
    return hashlib.sha256(image_content).hexdigest()

def download_image(file, id, name, token, out=None, frame=None):
