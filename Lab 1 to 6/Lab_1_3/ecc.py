from Crypto.PublicKey import ECC
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes
import base64

# Generate ECC key pair
def generate_keys(curve="P-256"):
    private_key = ECC.generate(curve=curve)
    public_key = private_key.public_key()
    return private_key, public_key

# Derive AES key from ECC shared secret
def derive_aes_key(private_key, peer_public_key):
    shared_secret = private_key.d * peer_public_key.pointQ  # ECDH
    secret_bytes = int(shared_secret.x).to_bytes(32, "big")
    return SHA256.new(secret_bytes).digest()  # 256-bit AES key

# Encrypt with ECC public key
def encrypt_message(message, recipient_public_key):
    # Ephemeral key pair for sender
    ephemeral_key = ECC.generate(curve="P-256")
    shared_key = derive_aes_key(ephemeral_key, recipient_public_key)

    # AES-GCM encryption
    cipher = AES.new(shared_key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(message.encode())

    return {
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(cipher.nonce).decode(),
        "tag": base64.b64encode(tag).decode(),
        "ephemeral_pub": ephemeral_key.public_key().export_key(format="PEM")
    }

# Decrypt with ECC private key
def decrypt_message(encrypted_data, recipient_private_key):
    ephemeral_pub = ECC.import_key(encrypted_data["ephemeral_pub"])
    shared_key = derive_aes_key(recipient_private_key, ephemeral_pub)

    cipher = AES.new(shared_key, AES.MODE_GCM, nonce=base64.b64decode(encrypted_data["nonce"]))
    plaintext = cipher.decrypt_and_verify(
        base64.b64decode(encrypted_data["ciphertext"]),
        base64.b64decode(encrypted_data["tag"])
    )
    return plaintext.decode()

# -------- MAIN PROGRAM --------
if __name__ == "__main__":
    # Take user input
    msg = input("Enter message to encrypt: ")

    # Generate recipient's ECC key pair
    private_key, public_key = generate_keys()

    print("\nPublic Key:\n", public_key.export_key(format="PEM"))
    print("\nPrivate Key:\n", private_key.export_key(format="PEM"))

    print("\nOriginal Message:", msg)

    # Encrypt
    encrypted = encrypt_message(msg, public_key)
    print("\nEncrypted Data:", encrypted)

    # Decrypt
    decrypted_msg = decrypt_message(encrypted, private_key)
    print("\nDecrypted Message:", decrypted_msg)
