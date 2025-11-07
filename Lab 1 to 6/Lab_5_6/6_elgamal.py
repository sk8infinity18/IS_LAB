import random
from hashlib import sha256

# --------------------------
# ElGamal Parameters
# --------------------------
p = 2357           # large prime
g = 2              # generator
x = random.randint(1, p-2)   # Alice's private key
y = pow(g, x, p)             # Alice's public key

message = b"My legal document from Alice."

# --------------------------
# Signing (ElGamal)
# --------------------------
def elgamal_sign(msg, p, g, x):
    m = int.from_bytes(sha256(msg).digest(), 'big')
    while True:
        k = random.randint(1, p-2)
        if pow(k, 1, p-1) != 0:
            break
    r = pow(g, k, p)
    k_inv = pow(k, -1, p-1)
    s = (k_inv * (m - x * r)) % (p-1)
    return r, s

r, s = elgamal_sign(message, p, g, x)
print("ElGamal Signature:", (r, s))

# --------------------------
# Verification (ElGamal)
# --------------------------
def elgamal_verify(msg, signature, p, g, y):
    r, s = signature
    m = int.from_bytes(sha256(msg).digest(), 'big')
    v1 = pow(g, m, p)
    v2 = (pow(y, r, p) * pow(r, s, p)) % p
    return v1 == v2

if elgamal_verify(message, (r, s), p, g, y):
    print("Signature verified! ✅")
else:
    print("Signature verification failed ❌")
