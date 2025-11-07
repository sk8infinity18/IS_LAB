from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

# Generate RSA key pair
def generate_keys(bits=2048):
    key = RSA.generate(bits)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

# Encrypt a message
def encrypt_message(message, public_key):
    key = RSA.import_key(public_key)
    cipher = PKCS1_OAEP.new(key)
    ciphertext = cipher.encrypt(message.encode())
    return ciphertext

# Decrypt a message
def decrypt_message(ciphertext, private_key):
    key = RSA.import_key(private_key)
    cipher = PKCS1_OAEP.new(key)
    plaintext = cipher.decrypt(ciphertext).decode()
    return plaintext

# -------- MAIN PROGRAM --------
if __name__ == "__main__":
    # Take user input
    msg = input("Enter the message to encrypt: ")

    # Generate keys
    private_key, public_key = generate_keys(bits=2048)

    print("\nPublic Key:\n", public_key.decode())
    print("\nPrivate Key:\n", private_key.decode())

    print("\nOriginal Message:", msg)

    # Encrypt
    ciphertext = encrypt_message(msg, public_key)
    print("\nCiphertext (hex):", ciphertext.hex())

    # Decrypt
    decrypted_msg = decrypt_message(ciphertext, private_key)
    print("\nDecrypted Message:", decrypted_msg)
