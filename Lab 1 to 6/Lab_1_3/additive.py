def preprocess_ad(text, remove_spaces):
    text = text.upper()
    if remove_spaces:
        text = text.replace(" ", "")
    return text

def additive_encrypt(text, key):
    result = ""
    for ch in text:
        if 'A' <= ch <= 'Z':  # Encrypt letters
            result += chr(((ord(ch) - 65 + key) % 26) + 65)
        elif '0' <= ch <= '9':  # Encrypt digits
            result += chr(((ord(ch) - 48 + key) % 10) + 48)
        else:
            result += ch  # Keep special chars unchanged
    return result

def additive_decrypt(cipher, key):
    result = ""
    for ch in cipher:
        if 'A' <= ch <= 'Z':  # Decrypt letters
            result += chr(((ord(ch) - 65 - key) % 26) + 65)
        elif '0' <= ch <= '9':  # Decrypt digits
            result += chr(((ord(ch) - 48 - key) % 10) + 48)
        else:
            result += ch  # Keep special chars unchanged
    return result

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    key = int(input("Enter the additive key (integer): "))
    remove_spaces_choice = input("Do you want to eliminate spaces? (Y/N): ").strip().upper()
    remove_spaces = (remove_spaces_choice == "Y")

    processed = preprocess_ad(message, remove_spaces)

    if choice == "E":
        encrypted = additive_encrypt(processed, key)
        decrypted = additive_decrypt(encrypted, key)
        print("\nOriginal Plaintext :", processed)
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted)
    elif choice == "D":
        decrypted = additive_decrypt(processed, key)
        encrypted = additive_encrypt(decrypted, key)
        print("\nOriginal Ciphertext:", processed)
        print("Decrypted Message  :", decrypted)
        print("Re-Encrypted Back  :", encrypted)
    else:
        print("Invalid choice! Please select E or D.")
