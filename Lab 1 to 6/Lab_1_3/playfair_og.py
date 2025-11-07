import string

def preprocess_pf(text):
    return "".join(text.upper().split())

def generate_matrix(key):
    key = preprocess_pf(key).replace("J", "I")  # classic Playfair merges I/J
    matrix = []
    used = set()

    # Add key letters first
    for ch in key:
        if ch not in used and ch in string.ascii_uppercase:
            matrix.append(ch)
            used.add(ch)

    # Add remaining letters
    for ch in string.ascii_uppercase:
        if ch == "J":  # skip J (merged with I)
            continue
        if ch not in used:
            matrix.append(ch)
            used.add(ch)

    # Reshape to 5x5
    return [matrix[i:i+5] for i in range(0, 25, 5)]

def find_position(matrix, ch):
    for r in range(5):
        for c in range(5):
            if matrix[r][c] == ch:
                return r, c
    return None

def process_digrams(text):
    text = text.replace("J", "I")  # merge I/J
    pairs = []
    i = 0
    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else "X"
        if a == b:
            pairs.append(a + "X")
            i += 1
        else:
            pairs.append(a + b)
            i += 2
    if len(pairs[-1]) == 1:  # odd length
        pairs[-1] = pairs[-1] + "X"
    return pairs

def encrypt(text, matrix):
    pairs = process_digrams(text)
    cipher = []
    for a, b in pairs:
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:  # same row
            cipher.append(matrix[r1][(c1+1)%5] + matrix[r2][(c2+1)%5])
        elif c1 == c2:  # same column
            cipher.append(matrix[(r1+1)%5][c1] + matrix[(r2+1)%5][c2])
        else:  # rectangle
            cipher.append(matrix[r1][c2] + matrix[r2][c1])
    return "".join(cipher)

def decrypt(cipher, matrix):
    pairs = [cipher[i:i+2] for i in range(0, len(cipher), 2)]
    plain = []
    for a, b in pairs:
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:  # same row
            plain.append(matrix[r1][(c1-1)%5] + matrix[r2][(c2-1)%5])
        elif c1 == c2:  # same column
            plain.append(matrix[(r1-1)%5][c1] + matrix[(r2-1)%5][c2])
        else:  # rectangle
            plain.append(matrix[r1][c2] + matrix[r2][c1])

    decrypted = "".join(plain)

    # --- Remove filler X's intelligently ---
    cleaned = []
    for i in range(len(decrypted)):
        # Remove X inserted between duplicate letters (e.g., LXL -> LL)
        if i > 0 and i < len(decrypted) - 1:
            if decrypted[i] == "X" and decrypted[i-1] == decrypted[i+1]:
                continue
        cleaned.append(decrypted[i])

    # Remove trailing X (used for padding odd length)
    if cleaned and cleaned[-1] == "X":
        cleaned = cleaned[:-1]

    return "".join(cleaned)

if __name__ == "__main__":
    choice = input("Do you want to Encrypt or Decrypt? (E/D): ").strip().upper()
    message = input("Enter the message: ")
    key = input("Enter the Playfair key word: ")

    processed = preprocess_pf(message)
    matrix = generate_matrix(key)

    print("\nPlayfair Matrix:")
    for row in matrix:
        print(" ".join(row))

    if choice == "E":
        en = encrypt(processed, matrix)
        print("\nOriginal Plaintext:", processed)
        print("Encrypted Message :", en)
        print("Decrypted Message :", decrypt(en, matrix))
    elif choice == "D":
        result = decrypt(processed, matrix)
        print("\nOriginal Ciphertext:", processed)
        print("Decrypted Message :", result)
    else:
        print("Invalid choice! Please select E or D.")
