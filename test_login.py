import requests
import base64
import time
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

BASE_URL = "http://127.0.0.1:8000/api"

def test_login(username, password):
    print(f"--- Testing Secure Login for '{username}' ---")
    
    # 1. Fetch Public Key
    print("1. Fetching RSA Public Key from backend...")
    res = requests.get(f"{BASE_URL}/security/public-key/")
    if res.status_code != 200:
        print("Failed to get public key:", res.text)
        return
    public_key_pem = res.json()["public_key"]
    print("Key fetched successfully.")

    # 2. Encrypt Payload
    print("2. Encrypting password + timestamp securely...")
    rsa_key = RSA.import_key(public_key_pem)
    cipher_rsa = PKCS1_OAEP.new(rsa_key)
    
    timestamp = str(int(time.time() * 1000))
    payload = f"{password}::{timestamp}"
    
    encrypted_bytes = cipher_rsa.encrypt(payload.encode('utf-8'))
    encrypted_payload = base64.b64encode(encrypted_bytes).decode('utf-8')
    
    # 3. Send Login POST Request
    print("3. Sending POST request to /api/auth/login/...")
    login_data = {
        "username": username,
        "encrypted_payload": encrypted_payload
    }
    
    login_res = requests.post(f"{BASE_URL}/auth/login/", json=login_data)
    
    if login_res.status_code == 200:
        print("\n✅ LOGIN SUCCESSFUL!")
        print("Access Token:")
        print(login_res.json().get("access"))
        print("Refresh Token:")
        print(login_res.json().get("refresh"))
    else:
        print("\n❌ LOGIN FAILED:", login_res.status_code)
        print(login_res.text)

if __name__ == "__main__":
    test_login("testuser", "password123")
