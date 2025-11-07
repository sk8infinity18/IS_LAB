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
    x = random.randint(1, p - 2)  # private key
    y = pow(g, x, p)              # public key component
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

# ---------- Homomorphic Comparison (Simulated) ----------
def homomorphic_comparison(ciphertext1, ciphertext2, public_key):
    """
    Simulated encrypted comparison between two ciphertexts.
    This demonstrates how ElGamal ciphertexts can be combined
    (not a true secure comparison).
    """
    p, g, y = public_key
    a1, b1 = ciphertext1
    a2, b2 = ciphertext2
    return ((a1 * a2) % p, (b1 * b2) % p)

# ---------- Main Program ----------
if __name__ == "__main__":
    print("=== ElGamal Encryption (With Threshold Comparison) ===")

    # Key generation
    public_key, private_key = generate_keypair(bits=16)
    print(f"\nPublic Key (p, g, y): {public_key}")
    print(f"Private Key (x): {private_key}")

    # User input
    bp1 = int(input("\nEnter blood pressure of Patient 1: "))
    bp2 = int(input("Enter blood pressure of Patient 2: "))
    threshold = int(input("Enter threshold value (e.g., 130): "))

    # Encrypt all values
    c1 = encrypt(bp1, public_key)
    c2 = encrypt(bp2, public_key)
    c_thresh = encrypt(threshold, public_key)

    print("\n--- Ciphertexts ---")
    print(f"Ciphertext of BP1: {c1}")
    print(f"Ciphertext of BP2: {c2}")
    print(f"Ciphertext of Threshold: {c_thresh}")

    # Simulated homomorphic comparison with threshold
    comp1 = homomorphic_comparison(c1, c_thresh, public_key)
    comp2 = homomorphic_comparison(c2, c_thresh, public_key)

    # Decrypt comparison results (for demonstration only)
    dec_comp1 = decrypt(comp1, private_key, public_key)
    dec_comp2 = decrypt(comp2, private_key, public_key)

    print("\n--- Decrypted Comparison Values (for demo only) ---")
    print(f"Comparison (Patient 1 vs Threshold): {dec_comp1}")
    print(f"Comparison (Patient 2 vs Threshold): {dec_comp2}")

    # Diagnosis logic (for demonstration)
    print("\n--- Diagnosis ---")
    if bp1 > threshold:
        print(f"Patient 1: High Blood Pressure detected (>{threshold})")
    else:
        print(f"Patient 1: Normal Blood Pressure")

    if bp2 > threshold:
        print(f"Patient 2: High Blood Pressure detected (>{threshold})")
    else:
        print(f"Patient 2: Normal Blood Pressure")
