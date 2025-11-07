import random
from math import gcd

# ---------- Helper Functions ----------
def get_prime(bits=8):
    """Generate a random small prime for simplicity."""
    while True:
        num = random.getrandbits(bits)
        if num < 3 or num % 2 == 0:
            continue
        for i in range(3, int(num**0.5) + 1, 2):
            if num % i == 0:
                break
        else:
            return num

def modinv(a, m):
    """Find modular inverse using Extended Euclidean Algorithm"""
    def egcd(a, b):
        if a == 0:
            return (b, 0, 1)
        else:
            g, y, x = egcd(b % a, a)
            return (g, x - (b // a) * y, y)
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception("Modular inverse does not exist")
    return x % m

# ---------- Key Generation ----------
def generate_keypair(bits=8):
    p = get_prime(bits)
    q = get_prime(bits)
    while q == p:
        q = get_prime(bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 3
    while gcd(e, phi) != 1:
        e += 2

    d = modinv(e, phi)
    return (e, n), (d, n)

# ---------- Encryption / Decryption ----------
def encrypt(m, pubkey):
    e, n = pubkey
    return pow(m, e, n)

def decrypt(c, privkey):
    d, n = privkey
    return pow(c, d, n)

# ---------- Main Program ----------
if __name__ == "__main__":
    print("=== RSA Multiplicative Homomorphism Demonstration ===")

    # Key generation
    public_key, private_key = generate_keypair(bits=8)
    e, n = public_key
    d, _ = private_key

    print(f"\nPublic Key (e, n): {public_key}")
    print(f"Private Key (d, n): {private_key}")

    # User input
    m1 = int(input("\nEnter first integer: "))
    m2 = int(input("Enter second integer: "))

    # Encrypt
    c1 = encrypt(m1, public_key)
    c2 = encrypt(m2, public_key)

    # Homomorphic multiplication
    c_product = (c1 * c2) % n

    # Decrypt the product
    decrypted_product = decrypt(c_product, private_key)

    # Output results
    print("\n--- Ciphertexts ---")
    print(f"Ciphertext of {m1}: {c1}")
    print(f"Ciphertext of {m2}: {c2}")
    print(f"Ciphertext of (m1 * m2): {c_product}")

    print("\n--- Results ---")
    print(f"Decrypted Product: {decrypted_product}")
    print(f"Verification: {m1} * {m2} = {m1 * m2}")
