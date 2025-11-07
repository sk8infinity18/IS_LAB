import random
import math

# ---------- Helper Functions ----------
def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a

def modinv(a, m):
    """Modular inverse using Extended Euclidean Algorithm"""
    def egcd(a, b):
        if a == 0:
            return (b, 0, 1)
        else:
            g, y, x = egcd(b % a, a)
            return (g, x - (b // a) * y, y)
    g, x, y = egcd(a, m)
    if g != 1:
        raise Exception("Modular inverse does not exist")
    else:
        return x % m

def get_prime(bits=16):
    """Generate a small random prime"""
    while True:
        num = random.getrandbits(bits)
        if num % 2 == 0:
            continue
        for i in range(3, int(math.sqrt(num)) + 1, 2):
            if num % i == 0:
                break
        else:
            return num

# ---------- ElGamal Key Generation ----------
def generate_keypair(bits=16):
    p = get_prime(bits)
    g = random.randint(2, p - 1)
    x = random.randint(1, p - 2)   # private key
    y = pow(g, x, p)               # public key component
    public_key = (p, g, y)
    private_key = x
    return public_key, private_key

# ---------- Encryption ----------
def encrypt(m, public_key):
    p, g, y = public_key
    k = random.randint(1, p - 2)
    a = pow(g, k, p)
    b = (m * pow(y, k, p)) % p
    return (a, b)

# ---------- Decryption ----------
def decrypt(ciphertext, private_key, public_key):
    p, g, y = public_key
    a, b = ciphertext
    s = pow(a, private_key, p)
    m = (b * modinv(s, p)) % p
    return m

# ---------- Homomorphic Multiplication ----------
def homomorphic_multiply(ciphertext1, ciphertext2, public_key):
    """
    ElGamal is multiplicatively homomorphic:
    E(m1) * E(m2) = E(m1 * m2)
    """
    p, g, y = public_key
    a1, b1 = ciphertext1
    a2, b2 = ciphertext2
    a_mul = (a1 * a2) % p
    b_mul = (b1 * b2) % p
    return (a_mul, b_mul)

# ---------- Main Program ----------
if __name__ == "__main__":
    print("=== ElGamal Homomorphic Multiplication Demo ===")

    # Key generation
    public_key, private_key = generate_keypair(bits=16)
    print(f"\nPublic Key (p, g, y): {public_key}")
    print(f"Private Key (x): {private_key}")

    # User input
    m1 = int(input("\nEnter first integer: "))
    m2 = int(input("Enter second integer: "))

    # Encrypt messages
    c1 = encrypt(m1, public_key)
    c2 = encrypt(m2, public_key)

    print("\n--- Ciphertexts ---")
    print(f"Ciphertext of {m1}: {c1}")
    print(f"Ciphertext of {m2}: {c2}")

    # Homomorphic multiplication (without decryption)
    c_product = homomorphic_multiply(c1, c2, public_key)

    print("\nCiphertext of Product (Encrypted m1 * m2):")
    print(c_product)

    # Decrypt product
    decrypted_product = decrypt(c_product, private_key, public_key)

    print("\n--- Results ---")
    print(f"Decrypted Product: {decrypted_product}")
    print(f"Verification: {m1} * {m2} = {m1 * m2}")
