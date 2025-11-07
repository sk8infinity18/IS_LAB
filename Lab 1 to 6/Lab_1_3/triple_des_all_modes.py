from Crypto.Cipher import DES3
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

def des3_process(mode, key, msg, operation, param=None):
    key_bytes = key.encode()
    if len(key_bytes) not in [16, 24]:
        raise ValueError("3DES key must be 16 or 24 characters long!")

    if mode == "ECB":
        cipher = DES3.new(key_bytes, DES3.MODE_ECB)
        if operation == "E":
            return cipher.encrypt(pad(msg.encode(), DES3.block_size)), None
        else:
            return unpad(cipher.decrypt(bytes.fromhex(msg)), DES3.block_size).decode(), None

    elif mode == "CBC":
        if operation == "E":
            iv = param or get_random_bytes(DES3.block_size)
            cipher = DES3.new(key_bytes, DES3.MODE_CBC, iv)
            return cipher.encrypt(pad(msg.encode(), DES3.block_size)), iv
        else:
            cipher = DES3.new(key_bytes, DES3.MODE_CBC, param)
            return unpad(cipher.decrypt(bytes.fromhex(msg)), DES3.block_size).decode(), None

    elif mode == "CFB":
        if operation == "E":
            iv = param or get_random_bytes(DES3.block_size)
            cipher = DES3.new(key_bytes, DES3.MODE_CFB, iv)
            return cipher.encrypt(msg.encode()), iv
        else:
            cipher = DES3.new(key_bytes, DES3.MODE_CFB, param)
            return cipher.decrypt(bytes.fromhex(msg)).decode(), None

    elif mode == "OFB":
        if operation == "E":
            iv = param or get_random_bytes(DES3.block_size)
            cipher = DES3.new(key_bytes, DES3.MODE_OFB, iv)
            return cipher.encrypt(msg.encode()), iv
        else:
            cipher = DES3.new(key_bytes, DES3.MODE_OFB, param)
            return cipher.decrypt(bytes.fromhex(msg)).decode(), None

    elif mode == "CTR":
        # For DES3 CTR, keep nonce <= 7 bytes (block=8, counter needs space)
        if operation == "E":
            nonce = param or get_random_bytes(7)
            cipher = DES3.new(key_bytes, DES3.MODE_CTR, nonce=nonce)
            return cipher.encrypt(msg.encode()), cipher.nonce
        else:
            cipher = DES3.new(key_bytes, DES3.MODE_CTR, nonce=param)
            return cipher.decrypt(bytes.fromhex(msg)).decode(), None

if __name__ == "__main__":
    operation = input("Encrypt or Decrypt? (E/D): ").upper()
    mode = input("Enter mode (ECB/CBC/CFB/OFB/CTR): ").upper()
    key = input("Enter Triple DES key (16 or 24 characters): ")

    param = None
    if mode in ["CBC","CFB","OFB"]:
        use_iv = input("Provide IV? (y/n): ").lower() == "y"
        if use_iv:
            param = get_bytes_input(f"Enter IV in hex ({DES3.block_size*2} hex digits = {DES3.block_size} bytes): ", DES3.block_size)
        else:
            param = get_random_bytes(DES3.block_size)
    elif mode == "CTR":
        use_nonce = input("Provide nonce? (y/n): ").lower() == "y"
        if use_nonce:
            param = get_bytes_input("Enter nonce in hex (max 7 bytes = 14 hex digits): ", max_size=7)
        else:
            param = get_random_bytes(7)

    if operation == "E":
        plaintext = input("Enter message to encrypt: ")
        encrypted, param = des3_process(mode, key, plaintext, "E", param)
        print("\nOriginal plaintext :", plaintext)
        print("Encrypted (hex)   :", encrypted.hex())
        if param: print(f"{'IV' if mode not in ['CTR'] else 'Nonce'} (hex):", param.hex())

        decrypted_back, _ = des3_process(mode, key, encrypted.hex(), "D", param)
        print("Decrypted back    :", decrypted_back)

        re_encrypted, _ = des3_process(mode, key, decrypted_back, "E", param)
        print("Re-encrypted (hex):", re_encrypted.hex())

    else:
        ciphertext = input("Enter ciphertext (hex): ")
        decrypted, _ = des3_process(mode, key, ciphertext, "D", param)
        print("\nOriginal ciphertext (hex):", ciphertext)
        print("Decrypted message         :", decrypted)

        re_encrypted, param = des3_process(mode, key, decrypted, "E", param)
        print("Re-encrypted (hex)        :", re_encrypted.hex())
        if param: print(f"{'IV' if mode not in ['CTR'] else 'Nonce'} (hex):", param.hex())

        decrypted_back, _ = des3_process(mode, key, re_encrypted.hex(), "D", param)
        print("Decrypted back            :", decrypted_back)

# Key length: must be 16 or 24 chars.

# Block size: DES3 uses 8 bytes.

# IV (CBC/CFB/OFB): must be 8 bytes = 16 hex chars.

# CTR nonce: max 7 bytes (14 hex chars) because the counter takes the last byte.

# Same round-trip verification as in DES and AES.