import numpy as np

def preprocess_hill(text):
    return "".join(text.upper().split())

def mod_inverse(a, m):
    """Find modular inverse of a under modulus m"""
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def matrix_mod_inv(matrix, modulus):
    """Compute modular inverse of a matrix under given modulus"""
    det = int(round(np.linalg.det(matrix))) % modulus
    det_inv = mod_inverse(det, modulus)
    if det_inv is None:
        raise ValueError(f"Matrix not invertible under mod {modulus}")

    n = matrix.shape[0]
    cofactors = np.zeros((n, n), dtype=int)
    for r in range(n):
        for c in range(n):
            minor = np.delete(np.delete(matrix, r, axis=0), c, axis=1)
            cofactors[r, c] = ((-1) ** (r + c)) * int(round(np.linalg.det(minor)))
    adjugate = cofactors.T % modulus
    return (det_inv * adjugate) % modulus

def hill_encrypt(plain, key_matrix):
    n = key_matrix.shape[0]
    if len(plain) % n != 0:
        plain += "X" * (n - len(plain) % n)

    cipher = ""
    for i in range(0, len(plain), n):
        block = [ord(ch) - 65 for ch in plain[i:i+n]]
        block_vec = np.array(block).reshape(-1, 1)
        enc_vec = np.dot(key_matrix, block_vec) % 26
        cipher += "".join(chr(int(num) + 65) for num in enc_vec.flatten())
    return cipher

def hill_decrypt(cipher, key_matrix):
    n = key_matrix.shape[0]
    inv_matrix = matrix_mod_inv(key_matrix, 26)

    plain = ""
    for i in range(0, len(cipher), n):
        block = [ord(ch) - 65 for ch in cipher[i:i+n]]
        block_vec = np.array(block).reshape(-1, 1)
        dec_vec = np.dot(inv_matrix, block_vec) % 26
        plain += "".join(chr(int(num) + 65) for num in dec_vec.flatten())

    # --- Padding cleanup ---
    # Strip trailing X only if they were added as padding (not part of message)
    plain = plain.rstrip("X")

    return plain

if __name__ == "__main__":
    choice = input("Do you want to (E)ncrypt or (D)ecrypt? ").upper()
    message = input("Enter the message: ")
    key_values = list(map(int, input("Enter key matrix values (space separated, row-wise): ").split()))
    n = int(len(key_values) ** 0.5)
    key_matrix = np.array(key_values).reshape(n, n)

    if choice == "E":
        plain = preprocess_hill(message)
        encrypted = hill_encrypt(plain, key_matrix)
        decrypted_back = hill_decrypt(encrypted, key_matrix)
        print("\nOriginal Plaintext :", plain)
        print("Encrypted Message  :", encrypted)
        print("Decrypted Back     :", decrypted_back)
    elif choice == "D":
        cipher = preprocess_hill(message)
        decrypted = hill_decrypt(cipher, key_matrix)
        encrypted_back = hill_encrypt(decrypted, key_matrix)
        print("\nCiphertext         :", cipher)
        print("Decrypted Message  :", decrypted)
        print("Encrypted Back     :", encrypted_back)
    else:
        print("Invalid choice! Please enter E or D.")

# 17 17 5 21 18 21 2 2 19