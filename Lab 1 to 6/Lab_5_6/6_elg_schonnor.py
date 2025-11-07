import random
import math
from hashlib import sha256

# ----------------------------
# HELPER FUNCTION FOR MOD INV
# ----------------------------
def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    else:
        g, y, x = extended_gcd(b % a, a)
        return g, x - (b//a)*y, y

def modinv(a, m):
    g, x, _ = extended_gcd(a, m)
    if g != 1:
        raise Exception('modular inverse does not exist')
    return x % m

# ===========================
# ELGAMAL DIGITAL SIGNATURE
# ===========================
p = 2357
g = 2

def elgamal_keygen(p, g):
    x = random.randint(1, p-2)
    y = pow(g, x, p)
    return x, y

def elgamal_sign(msg, p, g, x):
    m = int.from_bytes(sha256(msg).digest(), 'big')
    while True:
        k = random.randint(1, p-2)
        if math.gcd(k, p-1) == 1:
            break
    r = pow(g, k, p)
    k_inv = pow(k, -1, p-1)
    s = (k_inv * (m - x*r)) % (p-1)
    return r, s

def elgamal_verify(msg, signature, p, g, y):
    r, s = signature
    m = int.from_bytes(sha256(msg).digest(), 'big')
    v1 = pow(g, m, p)
    v2 = (pow(y, r, p) * pow(r, s, p)) % p
    return v1 == v2

# ===========================
# SCHNORR DIGITAL SIGNATURE
# ===========================
def schnorr_params():
    p = 2357
    q = 593
    g = pow(2, (p-1)//q, p)
    return p, q, g

def schnorr_keygen(q, g, p):
    x = random.randint(1, q-1)
    y = pow(g, x, p)
    return x, y

def schnorr_sign(msg, p, q, g, x):
    k = random.randint(1, q-1)
    r = pow(g, k, p)
    e = int.from_bytes(sha256(str(r).encode() + msg).digest(), 'big') % q
    s = (k + x*e) % q
    return e, s

def schnorr_verify(msg, signature, p, q, g, y):
    e, s = signature
    # Use modular inverse to handle y^e safely
    y_e = pow(y, e, p)
    y_e_inv = modinv(y_e, p)
    r = (pow(g, s, p) * y_e_inv) % p
    e_calc = int.from_bytes(sha256(str(r).encode() + msg).digest(), 'big') % q
    return e == e_calc

# ===========================
# MAIN PROGRAM
# ===========================

# Input messages
msg_alice = input("Alice, enter your message: ").encode()
msg_bob   = input("Bob, enter your message: ").encode()

# ---------------------------
# ELGAMAL SIGNING AND VERIFY (Alice)
# ---------------------------
x_a, y_a = elgamal_keygen(p, g)
r_a, s_a = elgamal_sign(msg_alice, p, g, x_a)
print("\nAlice's ElGamal Signature (hex):", hex(r_a), hex(s_a))
if elgamal_verify(msg_alice, (r_a, s_a), p, g, y_a):
    print("Bob verified Alice's message ✅")
else:
    print("Verification failed ❌")

# ---------------------------
# SCHNORR SIGNING AND VERIFY (Bob)
# ---------------------------
p_s, q_s, g_s = schnorr_params()
x_b_s, y_b_s = schnorr_keygen(q_s, g_s, p_s)
e_b, s_b_s = schnorr_sign(msg_bob, p_s, q_s, g_s, x_b_s)
print("\nBob's Schnorr Signature (hex):", hex(e_b), hex(s_b_s))
if schnorr_verify(msg_bob, (e_b, s_b_s), p_s, q_s, g_s, y_b_s):
    print("Alice verified Bob's message ✅")
else:
    print("Verification failed ❌")
