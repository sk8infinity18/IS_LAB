import numpy as np

# ---------- Utilities ----------
def preprocess(text):
    return "".join(text.upper().split())

def mod_inverse(a, m):
    a %= m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def matrix_mod_inv(matrix, modulus):
    det = int(round(np.linalg.det(matrix))) % modulus
    det_inv = mod_inverse(det, modulus)
    if det_inv is None:
        raise ValueError("Matrix not invertible under mod {}".format(modulus))
    n = matrix.shape[0]
    cofactors = np.zeros((n, n), dtype=int)
    for r in range(n):
        for c in range(n):
            minor = np.delete(np.delete(matrix, r, axis=0), c, axis=1)
            cofactors[r, c] = ((-1) ** (r + c)) * int(round(np.linalg.det(minor)))
    adjugate = cofactors.T % modulus
    return (det_inv * adjugate) % modulus

# ---------- Simple Caesar Shift for Digits ----------
def encrypt_digit(ch, shift=3):
    return str((int(ch) + shift) % 10)

def decrypt_digit(ch, shift=3):
    return str((int(ch) - shift) % 10)

# ---------- Hill Cipher Core ----------
def hill_encrypt_letters(letters, key_matrix):
    n = key_matrix.shape[0]
    pad_count = (n - (len(letters) % n)) % n
    letters_padded = letters + ["X"] * pad_count
    cipher_letters = []
    for i in range(0, len(letters_padded), n):
        block = np.array([ord(ch) - 65 for ch in letters_padded[i:i+n]], dtype=int)
        enc = (key_matrix.dot(block) % 26).astype(int)
        cipher_letters.extend(chr(int(x) + 65) for x in enc)
    return cipher_letters, pad_count

def hill_decrypt_letters(cipher_letters, key_matrix, pad_count):
    n = key_matrix.shape[0]
    inv = matrix_mod_inv(key_matrix, 26)
    plain_letters = []
    for i in range(0, len(cipher_letters), n):
        block = np.array([ord(ch) - 65 for ch in cipher_letters[i:i+n]], dtype=int)
        dec = (inv.dot(block) % 26).astype(int)
        plain_letters.extend(chr(int(x) + 65) for x in dec)
    if pad_count:
        plain_letters = plain_letters[:-pad_count]
    return plain_letters

# ---------- Combined Encryption / Decryption ----------
def hill_encrypt(text, key_matrix):
    text = preprocess(text)
    letters = [ch for ch in text if ch.isalpha()]
    digits = [ch for ch in text if ch.isdigit()]

    enc_letters, pad_count = hill_encrypt_letters(letters, key_matrix)
    enc_digits = [encrypt_digit(d) for d in digits]

    l_idx = d_idx = 0
    cipher_body = []
    for ch in text:
        if ch.isalpha():
            cipher_body.append(enc_letters[l_idx])
            l_idx += 1
        elif ch.isdigit():
            cipher_body.append(enc_digits[d_idx])
            d_idx += 1

    # Append extra encrypted letters (from padding)
    if l_idx < len(enc_letters):
        cipher_body.extend(enc_letters[l_idx:])

    # Append pad count as final digit
    cipher_body.append(str(pad_count))

    return ''.join(cipher_body)

def hill_decrypt(cipher, key_matrix):
    cipher = preprocess(cipher)
    if not cipher:
        return ""

    pad_marker = cipher[-1]
    if not pad_marker.isdigit():
        raise ValueError("Malformed ciphertext: final character must be pad-count digit.")
    pad_count = int(pad_marker)
    cipher_body = cipher[:-1]

    # Separate original part (excluding extra encrypted padding)
    # Count of letters in message before padding = total letters - pad_count
    cipher_letters = [ch for ch in cipher_body if ch.isalpha()]
    total_letters = len(cipher_letters)
    main_letter_count = total_letters - pad_count

    # main letters = letters used for actual message
    # extra letters = those added for padding encryption
    main_letters = cipher_letters[:total_letters]  # decrypt all, we'll trim after
    cipher_digits = [ch for ch in cipher_body if ch.isdigit()]

    # decrypt all letters including padding
    plain_letters = hill_decrypt_letters(main_letters, key_matrix, pad_count)
    plain_digits = [decrypt_digit(d) for d in cipher_digits]

    # Rebuild message only up to original message length (before padding)
    l_idx = d_idx = 0
    original_length = main_letter_count + len(cipher_digits)
    plain = []
    for ch in cipher_body[:original_length]:
        if ch.isalpha():
            plain.append(plain_letters[l_idx])
            l_idx += 1
        elif ch.isdigit():
            plain.append(plain_digits[d_idx])
            d_idx += 1

    return ''.join(plain)

# ---------- MAIN ----------
if __name__ == "__main__":
    choice = input("Do you want to (E)ncrypt or (D)ecrypt? ").strip().upper()
    message = input("Enter the message: ")
    key_values = list(map(int, input("Enter key matrix values (space separated, row-wise): ").split()))
    n = int(len(key_values) ** 0.5)
    if n * n != len(key_values):
        raise ValueError("Key values must form a square matrix (n*n numbers).")

    key_matrix = np.array(key_values, dtype=int).reshape(n, n)

    if choice == "E":
        encrypted = hill_encrypt(message, key_matrix)
        decrypted_back = hill_decrypt(encrypted, key_matrix)
        print("\nOriginal Plaintext :", preprocess(message))
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted_back)
    elif choice == "D":
        decrypted = hill_decrypt(message, key_matrix)
        print("\nCiphertext         :", preprocess(message))
        print("Decrypted Message  :", decrypted)
    else:
        print("Invalid choice! Please enter E or D.")

# 17 17 5 21 18 21 2 2 19