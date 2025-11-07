def preprocess_af(text, remove_spaces):
    text = text.upper()
    if remove_spaces:
        text = text.replace(" ", "")
    return text

# Affine encrypt for letters and digits
def affine_encrypt(text, a, b):
    result = ""
    for ch in text:
        if 'A' <= ch <= 'Z':  # Letters
            result += chr(((a * (ord(ch) - 65) + b) % 26) + 65)
        elif '0' <= ch <= '9':  # Digits
            result += chr(((a * (ord(ch) - 48) + b) % 10) + 48)
        else:
            result += ch  # Keep special chars unchanged
    return result

# Modular inverse function
def mod_inverse(a, m):
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

# Affine decrypt for letters and digits
def affine_decrypt(cipher, a, b):
    result = ""
    inv26 = mod_inverse(a, 26)  # for alphabets
    inv10 = mod_inverse(a, 10)  # for digits

    if inv26 is None or inv10 is None:
        raise ValueError("Multiplicative inverse does not exist for 'a' with 26 or 10!")

    for ch in cipher:
        if 'A' <= ch <= 'Z':  # Letters
            result += chr((inv26 * ((ord(ch) - 65 - b) % 26)) % 26 + 65)
        elif '0' <= ch <= '9':  # Digits
            result += chr((inv10 * ((ord(ch) - 48 - b) % 10)) % 10 + 48)
        else:
            result += ch  # Keep special chars unchanged
    return result

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    a = int(input("Enter 'a' (must be coprime with both 26 and 10): "))
    b = int(input("Enter 'b' (integer): "))
    remove_spaces_choice = input("Do you want to eliminate spaces? (Y/N): ").strip().upper()
    remove_spaces = (remove_spaces_choice == "Y")

    processed = preprocess_af(message, remove_spaces)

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
