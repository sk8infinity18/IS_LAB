from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

def double_des_encrypt(message, key1, key2):
    if len(key1) != 8 or len(key2) != 8:
        raise ValueError("Each DES key must be exactly 8 characters long!")

    # First encryption with key1
    cipher1 = DES.new(key1.encode(), DES.MODE_ECB)
    padded = pad(message.encode(), DES.block_size)
    first_encrypted = cipher1.encrypt(padded)

    # Second encryption with key2
    cipher2 = DES.new(key2.encode(), DES.MODE_ECB)
    encrypted = cipher2.encrypt(first_encrypted)

    return encrypted

def double_des_decrypt(ciphertext, key1, key2):
    if len(key1) != 8 or len(key2) != 8:
        raise ValueError("Each DES key must be exactly 8 characters long!")

    # First decryption with key2
    cipher2 = DES.new(key2.encode(), DES.MODE_ECB)
    first_decrypted = cipher2.decrypt(ciphertext)

    # Second decryption with key1
    cipher1 = DES.new(key1.encode(), DES.MODE_ECB)
    decrypted = unpad(cipher1.decrypt(first_decrypted), DES.block_size)

    return decrypted.decode()

if __name__ == "__main__":
    choice = input("Encrypt or Decrypt? (E/D): ").upper()
    key1 = input("Enter first 8-char DES key: ")
    key2 = input("Enter second 8-char DES key: ")

    if choice == "E":
        message = input("Enter message to encrypt: ")
        encrypted = double_des_encrypt(message, key1, key2)
        print("\nOriginal Message :", message)
        print("Encrypted (hex)  :", encrypted.hex())
        decrypted_back = double_des_decrypt(encrypted, key1, key2)
        print("Decrypted back   :", decrypted_back)

    elif choice == "D":
        ciphertext = input("Enter ciphertext (hex): ")
        encrypted_bytes = bytes.fromhex(ciphertext)
        decrypted = double_des_decrypt(encrypted_bytes, key1, key2)
        print("\nOriginal Ciphertext (hex):", ciphertext)
        print("Decrypted Message         :", decrypted)
        re_encrypted = double_des_encrypt(decrypted, key1, key2)
        print("Re-encrypted (hex)        :", re_encrypted.hex())

    else:
        print("Invalid choice! Please enter 'E' or 'D'.")
