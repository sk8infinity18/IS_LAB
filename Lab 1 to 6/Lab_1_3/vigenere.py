def preprocess_vg(text):
    return "".join(text.upper().split())

def vigenere_encrypt(text, key):
    key = preprocess_vg(key)
    cipher = []
    for i, ch in enumerate(text):
        k = key[i % len(key)]
        if 'A' <= ch <= 'Z':
            shift = ord(k) - 65
            cipher.append(chr(((ord(ch) - 65 + shift) % 26) + 65))
        elif '0' <= ch <= '9':
            shift = (ord(k) - 65) % 10
            cipher.append(chr(((ord(ch) - 48 + shift) % 10) + 48))
        else:
            cipher.append(ch)
    return "".join(cipher)

def vigenere_decrypt(cipher, key):
    key = preprocess_vg(key)
    plain = []
    for i, ch in enumerate(cipher):
        k = key[i % len(key)]
        if 'A' <= ch <= 'Z':
            shift = ord(k) - 65
            plain.append(chr(((ord(ch) - 65 - shift) % 26) + 65))
        elif '0' <= ch <= '9':
            shift = (ord(k) - 65) % 10
            plain.append(chr(((ord(ch) - 48 - shift) % 10) + 48))
        else:
            plain.append(ch)
    return "".join(plain)

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    key = input("Enter the Vigenere key (word): ")

    processed = preprocess_vg(message)

    if choice == "E":
        encrypted = vigenere_encrypt(processed, key)
        decrypted = vigenere_decrypt(encrypted, key)
        print("\nOriginal Plaintext:", processed)
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted)
    elif choice == "D":
        decrypted = vigenere_decrypt(processed, key)
        encrypted = vigenere_encrypt(decrypted, key)
        print("\nOriginal Ciphertext:", processed)
        print("Decrypted Message  :", decrypted)
        print("Re-Encrypted Back  :", encrypted)
    else:
        print("Invalid choice! Please select E or D.")
