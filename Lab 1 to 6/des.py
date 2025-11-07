from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


def des_process(mode, key, msg, operation, param=None):
    key_bytes = key.encode()

    if mode == "ECB":
        cipher = DES.new(key_bytes, DES.MODE_ECB)
        if operation == "E":
            return cipher.encrypt(pad(msg.encode(), DES.block_size)), None
        else:
            return unpad(cipher.decrypt(msg), DES.block_size).decode(), None

    elif mode == "CBC":
        if operation == "E":
            iv = param or get_random_bytes(DES.block_size)
            cipher = DES.new(key_bytes, DES.MODE_CBC, iv)
            return cipher.encrypt(pad(msg.encode(), DES.block_size)), iv
        else:
            cipher = DES.new(key_bytes, DES.MODE_CBC, param)
            return unpad(cipher.decrypt(msg), DES.block_size).decode(), None

    elif mode == "CFB":
        if operation == "E":
            iv = param or get_random_bytes(DES.block_size)
            cipher = DES.new(key_bytes, DES.MODE_CFB, iv)
            return cipher.encrypt(msg.encode()), iv
        else:
            cipher = DES.new(key_bytes, DES.MODE_CFB, param)
            return cipher.decrypt(msg).decode(), None

    elif mode == "OFB":
        if operation == "E":
            iv = param or get_random_bytes(DES.block_size)
            cipher = DES.new(key_bytes, DES.MODE_OFB, iv)
            return cipher.encrypt(msg.encode()), iv
        else:
            cipher = DES.new(key_bytes, DES.MODE_OFB, param)
            return cipher.decrypt(msg).decode(), None

    elif mode == "CTR":
        if operation == "E":
            cipher = DES.new(key_bytes, DES.MODE_CTR, nonce=param or get_random_bytes(7))
            return cipher.encrypt(msg.encode()), cipher.nonce
        else:
            cipher = DES.new(key_bytes, DES.MODE_CTR, nonce=param)
            return cipher.decrypt(msg).decode(), None


if __name__ == "__main__":
    operation = input("Encrypt or Decrypt? (E/D): ").upper()
    mode = input("Enter mode (ECB/CBC/CFB/OFB/CTR): ").upper()
    key = input("Enter 8-char DES key: ")
    if len(key) != 8:
        raise ValueError("Key must be 8 chars!")

    param = None
    if mode in ["CBC", "CFB", "OFB"]:
        use_iv = input("Provide IV? (y/n): ").lower() == "y"
        if use_iv:
            iv_input = input("Enter IV (8 characters): ")
            if len(iv_input) != 8:
                raise ValueError("IV must be 8 characters!")
            param = iv_input.encode()
        else:
            param = get_random_bytes(8)

    elif mode == "CTR":
        use_nonce = input("Provide nonce? (y/n): ").lower() == "y"
        if use_nonce:
            nonce_input = input("Enter nonce (max 7 characters): ")
            if len(nonce_input) > 7:
                raise ValueError("Nonce must be at most 7 characters!")
            param = nonce_input.encode()
        else:
            param = get_random_bytes(7)

    if operation == "E":
        plaintext = input("Enter message to encrypt: ")
        encrypted, param = des_process(mode, key, plaintext, "E", param)
        print("\nOriginal plaintext :", plaintext)
        print("Encrypted (hex)   :", encrypted.hex())
        if param:
            print(f"{'IV' if mode != 'CTR' else 'Nonce'} (chars):", param.decode(errors="ignore"))

        decrypted_back, _ = des_process(mode, key, encrypted, "D", param)
        print("Decrypted back    :", decrypted_back)

        re_encrypted, _ = des_process(mode, key, decrypted_back, "E", param)
        print("Re-encrypted (hex):", re_encrypted.hex())

    else:
        ciphertext = input("Enter ciphertext (hex): ")
        ciphertext_bytes = bytes.fromhex(ciphertext)
        decrypted, _ = des_process(mode, key, ciphertext_bytes, "D", param)
        print("\nOriginal ciphertext (hex):", ciphertext)
        print("Decrypted message         :", decrypted)

        re_encrypted, param = des_process(mode, key, decrypted, "E", param)
        print("Re-encrypted (hex)        :", re_encrypted.hex())
        if param:
            print(f"{'IV' if mode != 'CTR' else 'Nonce'} (chars):", param.decode(errors="ignore"))

        decrypted_back, _ = des_process(mode, key, re_encrypted, "D", param)
        print("Decrypted back            :", decrypted_back)

# qwertyui