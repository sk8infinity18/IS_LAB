from Crypto.Util.number import getPrime, inverse, bytes_to_long, long_to_bytes

# ----------------------------
# Key Generation
# ----------------------------
def generate_keys(bits=128):
    p = getPrime(bits)
    while p % 4 != 3:
        p = getPrime(bits)

    q = getPrime(bits)
    while q % 4 != 3:
        q = getPrime(bits)

    n = p * q
    public_key = n
    private_key = (p, q)
    return public_key, private_key

# ----------------------------
# Encryption with padding
# ----------------------------
def encrypt(message, n, padding=b'00'):
    m_bytes = padding + message.encode()
    m = bytes_to_long(m_bytes)
    c = pow(m, 2, n)
    return c

# ----------------------------
# Decryption with root printing
# ----------------------------
def decrypt(cipher, private_key, padding=b'00'):
    p, q = private_key

    mp = pow(cipher, (p + 1) // 4, p)
    mq = pow(cipher, (q + 1) // 4, q)

    yp = inverse(p, q)
    yq = inverse(q, p)

    r1 = (yp * p * mq + yq * q * mp) % (p * q)
    r2 = (p * q - r1) % (p * q)
    r3 = (yp * p * mq - yq * q * mp) % (p * q)
    r4 = (p * q - r3) % (p * q)

    roots = [r1, r2, r3, r4]
    print("\nFour possible roots (as strings if valid):")
    readable_roots = []
    for r in roots:
        try:
            m_bytes = long_to_bytes(r)
            readable_roots.append(m_bytes.decode())
            print(m_bytes.decode())
        except:
            readable_roots.append(str(r))
            print(r)

    # Find the correct root using padding
    for r in roots:
        try:
            m_bytes = long_to_bytes(r)
            if m_bytes.startswith(padding):
                correct_message = m_bytes[len(padding):].decode()
                print("\nCorrect decrypted message:", correct_message)
                return correct_message
        except:
            continue
    return None

# ----------------------------
# Demo
# ----------------------------
public_key, private_key = generate_keys(bits=128)
print("Public key (n):", public_key)
print("Private key (p, q):", private_key)

message = input("Enter the msg: ")
print("\nOriginal message:", message)

cipher = encrypt(message, public_key)
print("\nCiphertext:", cipher)

decrypted_message = decrypt(cipher, private_key)
