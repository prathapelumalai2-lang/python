import os
from Crypto.PublicKey import RSA

def setup_rsa_keys(private_key_path, public_key_path):
    # Check if keys exist
    if os.path.exists(private_key_path) and os.path.exists(public_key_path):
        return

    print("Generating new RSA Keypair for Secure Auth...")
    # Generate keys
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()

    # Ensure directory exists
    os.makedirs(os.path.dirname(private_key_path), exist_ok=True)

    with open(private_key_path, "wb") as f:
        f.write(private_key)

    with open(public_key_path, "wb") as f:
        f.write(public_key)
    
    print(f"Keys generated at: {private_key_path}")
