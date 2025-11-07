from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

def get_bytes_input(prompt, size=None, max_size=None):
    val = input(prompt)
    if val:
        b = bytes.fromhex(val)
        if size and len(b) != size:
            raise ValueError(f"Input must be exactly {size} bytes ({size*2} hex digits)!")
        if max_size and len(b) > max_size:
            raise ValueError(f"Input too long! Max {max_size} bytes allowed.")
        return b
    return None

def aes_process(mode, key, msg, operation, param=None):
    key_bytes = key.encode()
    if len(key_bytes) not in [16, 24, 32]:
        raise ValueError("AES key must be 16, 24, or 32 characters long!")

    if mode == "ECB":
        cipher = AES.new(key_bytes, AES.MODE_ECB)
        if operation=="E":
            return cipher.encrypt(pad(msg.encode(), AES.block_size)), None
        else:
            return unpad(cipher.decrypt(bytes.fromhex(msg)), AES.block_size).decode(), None

    elif mode == "CBC":
        if operation=="E":
            iv = param or get_random_bytes(AES.block_size)
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
            return cipher.encrypt(pad(msg.encode(), AES.block_size)), iv
        else:
            cipher = AES.new(key_bytes, AES.MODE_CBC, param)
            return unpad(cipher.decrypt(bytes.fromhex(msg)), AES.block_size).decode(), None

    elif mode == "CFB":
        if operation=="E":
            iv = param or get_random_bytes(AES.block_size)
            cipher = AES.new(key_bytes, AES.MODE_CFB, iv)
            return cipher.encrypt(msg.encode()), iv
        else:
            cipher = AES.new(key_bytes, AES.MODE_CFB, param)
            return cipher.decrypt(bytes.fromhex(msg)).decode(), None

    elif mode == "OFB":
        if operation=="E":
            iv = param or get_random_bytes(AES.block_size)
            cipher = AES.new(key_bytes, AES.MODE_OFB, iv)
            return cipher.encrypt(msg.encode()), iv
        else:
            cipher = AES.new(key_bytes, AES.MODE_OFB, param)
            return cipher.decrypt(bytes.fromhex(msg)).decode(), None

    elif mode == "CTR":
        # CTR nonce max 8 bytes (16 hex digits)
        if operation=="E":
            nonce = param or get_random_bytes(8)
            cipher = AES.new(key_bytes, AES.MODE_CTR, nonce=nonce)
            return cipher.encrypt(msg.encode()), cipher.nonce
        else:
            cipher = AES.new(key_bytes, AES.MODE_CTR, nonce=param)
            return cipher.decrypt(bytes.fromhex(msg)).decode(), None

if __name__ == "__main__":
    operation = input("Encrypt or Decrypt? (E/D): ").upper()
    mode = input("Enter mode (ECB/CBC/CFB/OFB/CTR): ").upper()
    key = input("Enter AES key (16, 24, or 32 characters): ")

    param = None
    if mode in ["CBC","CFB","OFB"]:
        use_iv = input("Provide IV? (y/n): ").lower() == "y"
        if use_iv:
            param = get_bytes_input(f"Enter IV in hex ({AES.block_size*2} hex digits = {AES.block_size} bytes): ", AES.block_size)
        else:
            param = get_random_bytes(AES.block_size)
    elif mode=="CTR":
        use_nonce = input("Provide nonce? (y/n): ").lower() == "y"
        if use_nonce:
            param = get_bytes_input("Enter nonce in hex (max 8 bytes = 16 hex digits): ", max_size=8)
        else:
            param = get_random_bytes(8)

    if operation=="E":
        plaintext = input("Enter message to encrypt: ")
        encrypted, param = aes_process(mode, key, plaintext, "E", param)
        print("\nOriginal plaintext :", plaintext)
        print("Encrypted (hex)   :", encrypted.hex())
        if param: print(f"{'IV' if mode not in ['CTR'] else 'Nonce'} (hex) :", param.hex())

        decrypted_back, _ = aes_process(mode, key, encrypted.hex(), "D", param)
        print("Decrypted back    :", decrypted_back)

        re_encrypted, _ = aes_process(mode, key, decrypted_back, "E", param)
        print("Re-encrypted (hex):", re_encrypted.hex())

    else:
        ciphertext = input("Enter ciphertext (hex): ")
        decrypted, _ = aes_process(mode, key, ciphertext, "D", param)
        print("\nOriginal ciphertext (hex):", ciphertext)
        print("Decrypted message         :", decrypted)

        re_encrypted, param = aes_process(mode, key, decrypted, "E", param)
        print("Re-encrypted (hex)        :", re_encrypted.hex())
        if param: print(f"{'IV' if mode not in ['CTR'] else 'Nonce'} (hex) :", param.hex())

        decrypted_back, _ = aes_process(mode, key, re_encrypted.hex(), "D", param)
        print("Decrypted back            :", decrypted_back)

# 1234567890qwerty - 16 char key
# A7xP9qL2mT4sV8rB1nW5dC6jZ0yH3kFg - 32 char key
# Random IV = 000102030405060708090a0b0c0d0e0f