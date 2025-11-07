from Crypto.Cipher import DES3
from Crypto.Util.Padding import pad, unpad

def triple_des_encrypt(message, key):
    key_bytes = key.encode("utf-8")
    if len(key_bytes) not in [16, 24]:
        raise ValueError("3DES key must be 16 or 24 characters long!")

    cipher = DES3.new(key_bytes, DES3.MODE_ECB)
    padded_text = pad(message.encode("utf-8"), DES3.block_size)
    encrypted = cipher.encrypt(padded_text)
    return encrypted

def triple_des_decrypt(ciphertext, key):
    key_bytes = key.encode("utf-8")
    cipher = DES3.new(key_bytes, DES3.MODE_ECB)
    decrypted = unpad(cipher.decrypt(ciphertext), DES3.block_size)
    return decrypted.decode("utf-8")

if __name__ == "__main__":
    choice = input("Encrypt or Decrypt? (E/D): ").upper()
    key = input("Enter the Triple DES key (16 or 24 characters): ")

    if choice == "E":
        message = input("Enter the message to encrypt: ")
        encrypted = triple_des_encrypt(message, key)
        print("\nOriginal Message :", message)
        print("Encrypted (hex)  :", encrypted.hex())
        decrypted_back = triple_des_decrypt(encrypted, key)
        print("Decrypted back   :", decrypted_back)

    elif choice == "D":
        ciphertext = input("Enter ciphertext (hex): ")
        encrypted_bytes = bytes.fromhex(ciphertext)
        decrypted = triple_des_decrypt(encrypted_bytes, key)
        print("\nOriginal Ciphertext (hex):", ciphertext)
        print("Decrypted Message         :", decrypted)
        re_encrypted = triple_des_encrypt(decrypted, key)
        print("Re-encrypted (hex)        :", re_encrypted.hex())

    else:
        print("Invalid choice! Please enter 'E' or 'D'.")
