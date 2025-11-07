def preprocess_af(text):
    # Convert to uppercase and remove spaces automatically
    return text.upper().replace(" ", "")

def affine_encrypt(text, a, b):
    result = ""
    for ch in text:
        if 'A' <= ch <= 'Z':  # Encrypt only alphabets
            result += chr(((a * (ord(ch) - 65) + b) % 26) + 65)
        else:
            result += ch  # Leave non-alphabet characters unchanged
    return result

def mod_inverse(a, m):
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def affine_decrypt(cipher, a, b):
    result = ""
    inv26 = mod_inverse(a, 26)
    if inv26 is None:
        raise ValueError("'a' has no modular inverse mod 26. Choose a coprime with 26!")

    for ch in cipher:
        if 'A' <= ch <= 'Z':  # Decrypt only alphabets
            result += chr((inv26 * ((ord(ch) - 65 - b) % 26)) % 26 + 65)
        else:
            result += ch
    return result

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    a = int(input("Enter 'a' (must be coprime with 26): "))
    b = int(input("Enter 'b' (integer): "))

    processed = preprocess_af(message)

    if choice == "E":
        encrypted = affine_encrypt(processed, a, b)
        decrypted = affine_decrypt(encrypted, a, b)
        print("\nOriginal Plaintext :", processed)
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted)
    elif choice == "D":
        decrypted = affine_decrypt(processed, a, b)
        encrypted = affine_encrypt(decrypted, a, b)
        print("\nOriginal Ciphertext:", processed)
        print("Decrypted Message  :", decrypted)
        print("Re-Encrypted Back  :", encrypted)
    else:
        print("Invalid choice! Please select E or D.")
