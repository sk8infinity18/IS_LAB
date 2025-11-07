def preprocess_at(text):
    # Convert to uppercase, remove spaces
    return text.upper().replace(" ", "")

# Define custom alphabet (A-Z + 0-9)
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
ALPHABET_SIZE = len(ALPHABET)

def char_to_index(ch):
    return ALPHABET.index(ch) if ch in ALPHABET else None

def index_to_char(idx):
    return ALPHABET[idx % ALPHABET_SIZE]

def autokey_encrypt(text, key):
    cipher = []
    # Expanded key = initial integer key + message chars
    expanded_key = [key] + [char_to_index(ch) for ch in text if ch in ALPHABET]
    for i, ch in enumerate(text):
        idx = char_to_index(ch)
        if idx is not None:
            shift = expanded_key[i]
            cipher.append(index_to_char((idx + shift) % ALPHABET_SIZE))
        else:
            cipher.append(ch)  # Non-alphanumeric stays same
    return "".join(cipher)

def autokey_decrypt(cipher, key):
    plain = []
    expanded_key = [key]  # Will grow with recovered plaintext
    for i, ch in enumerate(cipher):
        idx = char_to_index(ch)
        if idx is not None:
            shift = expanded_key[i]
            p = (idx - shift) % ALPHABET_SIZE
            plain.append(index_to_char(p))
            expanded_key.append(p)  # Add recovered plaintext index
        else:
            plain.append(ch)  # Keep non-alphanumeric as is
    return "".join(plain)

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    key = int(input("Enter the Autokey key (integer): "))

    processed = preprocess_at(message)

    if choice == "E":
        encrypted = autokey_encrypt(processed, key)
        decrypted = autokey_decrypt(encrypted, key)
        print("\nOriginal Plaintext :", processed)
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted)
    elif choice == "D":
        decrypted = autokey_decrypt(processed, key)
        encrypted = autokey_encrypt(decrypted, key)
        print("\nOriginal Ciphertext:", processed)
        print("Decrypted Message  :", decrypted)
        print("Re-Encrypted Back  :", encrypted)
    else:
        print("Invalid choice! Please select E or D.")
