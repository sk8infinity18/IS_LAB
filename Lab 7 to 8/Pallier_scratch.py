import random
import math

# ---------- Helper Functions ----------
def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a

def lcm(a, b):
    return abs(a * b) // gcd(a, b)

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
        raise Exception('Modular inverse does not exist')
    else:
        return x % m

def L(u, n):
    """Paillier L function: L(u) = (u - 1) / n"""
    return (u - 1) // n

def get_prime(bits=16):
    """Generates a random small prime number"""
    while True:
        num = random.getrandbits(bits)
        if num % 2 == 0:
            continue
        for i in range(3, int(math.sqrt(num)) + 1, 2):
            if num % i == 0:
                break
        else:
            return num

# ---------- Paillier Key Generation ----------
def generate_keypair(bits=16):
    p = get_prime(bits)
    q = get_prime(bits)
    while p == q:
        q = get_prime(bits)

    n = p * q
    n_sq = n * n
    lam = lcm(p - 1, q - 1)
    g = n + 1  # typical choice for Paillier

    # Compute mu
    x = pow(g, lam, n_sq)
    Lx = L(x, n)
    mu = modinv(Lx, n)

    public_key = (n, g)
    private_key = (lam, mu)
    return public_key, private_key

# ---------- Encryption ----------
def encrypt(m, public_key):
    n, g = public_key
    n_sq = n * n
    r = random.randint(1, n - 1)
    while gcd(r, n) != 1:
        r = random.randint(1, n - 1)
    c = (pow(g, m, n_sq) * pow(r, n, n_sq)) % n_sq
    return c

# ---------- Decryption ----------
def decrypt(c, public_key, private_key):
    n, g = public_key
    lam, mu = private_key
    n_sq = n * n
    x = pow(c, lam, n_sq)
    Lx = L(x, n)
    m = (Lx * mu) % n
    return m

# ---------- Demonstration ----------
if __name__ == "__main__":
    print("=== Paillier Cryptosystem (From Scratch, Full Ciphertext) ===")

    # Key generation
    public_key, private_key = generate_keypair(bits=16)
    print(f"\nPublic Key (n, g): {public_key}")
    print(f"Private Key (λ, μ): {private_key}")

    # User input
    a = int(input("\nEnter first integer: "))
    b = int(input("Enter second integer: "))

    # Encryption
    c1 = encrypt(a, public_key)
    c2 = encrypt(b, public_key)

    # Homomorphic addition (multiplying ciphertexts)
    n, g = public_key
    n_sq = n * n
    c_sum = (c1 * c2) % n_sq

    # Decryption
    decrypted_sum = decrypt(c_sum, public_key, private_key)

    # Display results
    print("\n--- Ciphertexts (Full) ---")
    print(f"Ciphertext of {a}: {c1}")
    print(f"Ciphertext of {b}: {c2}")
    print(f"Ciphertext of (a + b): {c_sum}")

    print("\n--- Results ---")
    print(f"Decrypted Sum: {decrypted_sum}")
    print(f"Verification: {a} + {b} = {a + b}")
