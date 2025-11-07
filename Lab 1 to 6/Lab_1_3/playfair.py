import string

def preprocess_pf(text):
    """Convert to uppercase and remove spaces."""
    return "".join(text.upper().split())

def generate_matrix(key):
    key = preprocess_pf(key).replace("J", "I")
    matrix = []
    used = set()

    for ch in key:
        if ch not in used and ch in string.ascii_uppercase:
            matrix.append(ch)
            used.add(ch)

    for ch in string.ascii_uppercase:
        if ch == "J":
            continue
        if ch not in used:
            matrix.append(ch)
            used.add(ch)

    return [matrix[i:i+5] for i in range(0, 25, 5)]

def find_position(matrix, ch):
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == ch:
                return r, c
    return None

def process_digrams_noX(text):
    """Form pairs without adding filler 'X'."""
    text = text.replace("J", "I")
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else ""
        if b:
            pairs.append(a + b)
            i += 2
        else:
            pairs.append(a)
            i += 1
    return pairs

def encrypt_playfair(text, matrix):
    pairs = process_digrams_noX(text)
    cipher = []
    for pair in pairs:
        if len(pair) == 1:
            cipher.append(pair)
            continue
        a, b = pair
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:
            cipher.append(matrix[r1][(c1+1)%5] + matrix[r2][(c2+1)%5])
        elif c1 == c2:
            cipher.append(matrix[(r1+1)%5][c1] + matrix[(r2+1)%5][c2])
        else:
            cipher.append(matrix[r1][c2] + matrix[r2][c1])
    return "".join(cipher)

def decrypt_playfair(cipher, matrix):
    pairs = [cipher[i:i+2] for i in range(0, len(cipher), 2)]
    plain = []
    for pair in pairs:
        if len(pair) == 1:
            plain.append(pair)
            continue
        a, b = pair
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:
            plain.append(matrix[r1][(c1-1)%5] + matrix[r2][(c2-1)%5])
        elif c1 == c2:
            plain.append(matrix[(r1-1)%5][c1] + matrix[(r2-1)%5][c2])
        else:
            plain.append(matrix[r1][c2] + matrix[r2][c1])
    return "".join(plain)

# ===== Number shift logic =====
def shift_number(n): return str((int(n) + 3) % 10)
def unshift_number(n): return str((int(n) - 3) % 10)

# ===== Combined encryption/decryption =====
def encrypt_full(msg, matrix):
    msg = preprocess_pf(msg)
    result = ""
    temp = ""
    for ch in msg:
        if ch.isalpha():
            temp += ch
        elif ch.isdigit():
            if temp:
                result += encrypt_playfair(temp, matrix)
                temp = ""
            result += shift_number(ch)
        # ignore spaces and symbols entirely (truncate)
    if temp:
        result += encrypt_playfair(temp, matrix)
    return result

def decrypt_full(msg, matrix):
    msg = preprocess_pf(msg)
    result = ""
    temp = ""
    for ch in msg:
        if ch.isalpha():
            temp += ch
        elif ch.isdigit():
            if temp:
                result += decrypt_playfair(temp, matrix)
                temp = ""
            result += unshift_number(ch)
    if temp:
        result += decrypt_playfair(temp, matrix)
    return result

# ===== Main =====
if __name__ == "__main__":
    choice = input("Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    key = input("Enter the Playfair key: ")

    matrix = generate_matrix(key)
    print("\nPlayfair Matrix:")
    for row in matrix:
        print(" ".join(row))

    if choice == "E":
        enc = encrypt_full(message, matrix)
        print("\nCiphertext:", enc)
        print("Decrypted Back:", decrypt_full(enc, matrix))
    elif choice == "D":
        dec = decrypt_full(message, matrix)
        print("\nDecrypted Plaintext:", dec)
        print("Re-Encrypted (for check):", encrypt_full(dec, matrix))
    else:
        print("Invalid choice! Please select E or D.")
