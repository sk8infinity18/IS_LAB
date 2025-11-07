import random
import math
from hashlib import sha256

# --------------------------
# ElGamal Parameters
# --------------------------
p = 2357           # large prime
g = 2              # generator

# --------------------------
# Key Generation
# --------------------------
def elgamal_keygen(p, g):
    x = random.randint(1, p-2)  # private key
    y = pow(g, x, p)             # public key
    return x, y

# --------------------------
# Signing Function
# --------------------------
def elgamal_sign(msg, p, g, x):
    m = int.from_bytes(sha256(msg).digest(), 'big')
    while True:
        k = random.randint(1, p-2)
        if math.gcd(k, p-1) == 1:  # ensure k has modular inverse
            break
    r = pow(g, k, p)
    k_inv = pow(k, -1, p-1)  # modular inverse exists now
    s = (k_inv * (m - x * r)) % (p-1)
    return r, s

# --------------------------
# Verification Function
# --------------------------
def elgamal_verify(msg, signature, p, g, y):
    r, s = signature
    m = int.from_bytes(sha256(msg).digest(), 'big')
    v1 = pow(g, m, p)
    v2 = (pow(y, r, p) * pow(r, s, p)) % p
    return v1 == v2

# --------------------------
# Main Program
# --------------------------
# Alice and Bob input messages
msg_alice = input("Alice, enter your message: ").encode()
msg_bob   = input("Bob, enter your message: ").encode()

# Generate key pairs
x_a, y_a = elgamal_keygen(p, g)
x_b, y_b = elgamal_keygen(p, g)

# --------------------------
# Alice signs her message
r_a, s_a = elgamal_sign(msg_alice, p, g, x_a)
print("\nAlice's ElGamal Signature (hex):", hex(r_a), hex(s_a))

# Bob verifies Alice's message
if elgamal_verify(msg_alice, (r_a, s_a), p, g, y_a):
    print("Bob verified Alice's message ✅")
else:
    print("Verification failed ❌")

# --------------------------
# Bob signs his message
r_b, s_b = elgamal_sign(msg_bob, p, g, x_b)
print("\nBob's ElGamal Signature (hex):", hex(r_b), hex(s_b))

# Alice verifies Bob's message
if elgamal_verify(msg_bob, (r_b, s_b), p, g, y_b):
    print("Alice verified Bob's message ✅")
else:
    print("Verification failed ❌")
