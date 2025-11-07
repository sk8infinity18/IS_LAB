def preprocess_ml(text):
    return text.upper().replace(" ", "")

def mod_inverse(a, m):
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def multiplicative_encrypt(text, key_alpha):
    key_num = 3  # default key for numbers
    cipher = ""
    for ch in text:
        if 'A' <= ch <= 'Z':
            cipher += chr(((ord(ch) - 65) * key_alpha % 26) + 65)
        elif '0' <= ch <= '9':
            cipher += chr(((ord(ch) - 48) * key_num % 10) + 48)
        else:
            cipher += ch
    return cipher

def multiplicative_decrypt(cipher, key_alpha):
    key_num = 3  # same default key for numbers
    inv_alpha = mod_inverse(key_alpha, 26)
    inv_num = mod_inverse(key_num, 10)
    if inv_alpha is None or inv_num is None:
        raise ValueError("Multiplicative inverse does not exist for one of the keys!")

    plain = ""
    for ch in cipher:
        if 'A' <= ch <= 'Z':
            plain += chr(((ord(ch) - 65) * inv_alpha % 26) + 65)
        elif '0' <= ch <= '9':
            plain += chr(((ord(ch) - 48) * inv_num % 10) + 48)
        else:
            plain += ch
    return plain

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    key_alpha = int(input("Enter the multiplicative key for letters (coprime with 26): "))

    processed = preprocess_ml(message)

    if choice == "E":
        encrypted = multiplicative_encrypt(processed, key_alpha)
        decrypted = multiplicative_decrypt(encrypted, key_alpha)
        print("\nOriginal Plaintext :", processed)
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted)
    elif choice == "D":
        decrypted = multiplicative_decrypt(processed, key_alpha)
        encrypted = multiplicative_encrypt(decrypted, key_alpha)
        print("\nOriginal Ciphertext:", processed)
        print("Decrypted Message  :", decrypted)
        print("Re-Encrypted Back  :", encrypted)
    else:
        print("Invalid choice! Please select E or D.")
