import hashlib
import random
from Crypto.Util.number import getPrime, inverse, getRandomRange
from math import gcd

# --------------------- HASHING FUNCTIONS ---------------------
def custom_hash(input_string):
    hash_value = 5381
    for char in input_string:
        hash_value = ((hash_value * 33) + ord(char)) & 0xFFFFFFFF
        hash_value ^= (hash_value >> 16)
    return hex(hash_value & 0xFFFFFFFF)[2:]

def compute_hash(text, method):
    if method == "normal":
        return custom_hash(text)
    elif method == "md5":
        return hashlib.md5(text.encode()).hexdigest()
    elif method == "sha1":
        return hashlib.sha1(text.encode()).hexdigest()
    elif method == "sha256":
        return hashlib.sha256(text.encode()).hexdigest()
    elif method == "sha512":
        return hashlib.sha512(text.encode()).hexdigest()
    else:
        return None

# --------------------- RSA DIGITAL SIGNATURE ---------------------
def rsa_keygen(bits=1024):
    p = getPrime(bits//2)
    q = getPrime(bits//2)
    n = p * q
    phi = (p-1)*(q-1)
    e = 65537
    d = inverse(e, phi)
    return (e, n), (d, n)

def rsa_sign(message_hash_int, private_key):
    d, n = private_key
    return pow(message_hash_int, d, n)

def rsa_verify(message_hash_int, signature, public_key):
    e, n = public_key
    return pow(signature, e, n) == message_hash_int

# --------------------- ELGAMAL DIGITAL SIGNATURE ---------------------
def elgamal_keygen(bits=256):
    p = getPrime(bits)
    g = random.randint(2, p-2)
    x = random.randint(1, p-2)
    y = pow(g, x, p)
    return (p, g, y), x

def elgamal_sign(message_hash_int, private_key, public_key):
    p, g, y = public_key
    x = private_key
    while True:
        k = random.randint(1, p-2)
        if gcd(k, p-1) == 1:
            break
    r = pow(g, k, p)
    s = ((message_hash_int - x*r) * inverse(k, p-1)) % (p-1)
    return (r, s)

def elgamal_verify(message_hash_int, signature, public_key):
    p, g, y = public_key
    r, s = signature
    if not (0 < r < p):
        return False
    v1 = (pow(y, r, p) * pow(r, s, p)) % p
    v2 = pow(g, message_hash_int, p)
    return v1 == v2

# --------------------- SCHNORR DIGITAL SIGNATURE ---------------------
def schnorr_keygen(bits=256):
    q = getPrime(bits)
    p = 2*q + 1
    g = 2
    x = random.randint(1, q-1)
    y = pow(g, x, p)
    return (p, q, g, y), x

def schnorr_sign(message_hash_int, private_key, public_key):
    p, q, g, y = public_key
    x = private_key
    k = random.randint(1, q-1)
    r = pow(g, k, p)
    e = (message_hash_int + r) % q
    s = (k + x*e) % q
    return (e, s)

def schnorr_verify(message_hash_int, signature, public_key):
    p, q, g, y = public_key
    e, s = signature
    r_v = (pow(g, s, p) * pow(y, -e, p)) % p
    e_v = (message_hash_int + r_v) % q
    return e_v == e

# --------------------- MAIN PROGRAM ---------------------
if __name__ == "__main__":
    print("=== DIGITAL SIGNATURE SIMULATION ===")
    message = input("Enter your message: ")

    print("\nChoose hashing algorithm:")
    print("1. Normal custom hash")
    print("2. MD5")
    print("3. SHA-1")
    print("4. SHA-256")
    print("5. SHA-512")
    h_choice = input("Enter choice (1-5): ")

    hash_methods = {
        "1": "normal",
        "2": "md5",
        "3": "sha1",
        "4": "sha256",
        "5": "sha512"
    }
    hash_method = hash_methods.get(h_choice)
    if not hash_method:
        print("Invalid hash choice.")
        exit()

    # Compute message hash
    msg_hash = compute_hash(message, hash_method)
    msg_hash_int = int(msg_hash, 16)
    print(f"\n[{hash_method.upper()}] Hash of Message: {msg_hash}")

    print("\nChoose Signature Scheme:")
    print("1. RSA")
    print("2. ElGamal")
    print("3. Schnorr")
    s_choice = input("Enter choice (1-3): ")

    # Signature generation
    if s_choice == "1":
        print("\n--- Using RSA Digital Signature ---")
        pub, priv = rsa_keygen()
        signature = rsa_sign(msg_hash_int, priv)
        valid = rsa_verify(msg_hash_int, signature, pub)

    elif s_choice == "2":
        print("\n--- Using ElGamal Digital Signature ---")
        pub, priv = elgamal_keygen()
        signature = elgamal_sign(msg_hash_int, priv, pub)
        valid = elgamal_verify(msg_hash_int, signature, pub)

    elif s_choice == "3":
        print("\n--- Using Schnorr Digital Signature ---")
        pub, priv = schnorr_keygen()
        signature = schnorr_sign(msg_hash_int, priv, pub)
        valid = schnorr_verify(msg_hash_int, signature, pub)
    else:
        print("Invalid signature choice.")
        exit()

    print("\nGenerated Signature:", signature)

    # --------------------- Verification Step ---------------------
    print("\n=== LOCAL VERIFICATION ===")
    recomputed_hash = compute_hash(message, hash_method)
    print(f"Stored Message Hash    : {msg_hash}")
    print(f"Locally Recomputed Hash : {recomputed_hash}")

    if msg_hash == recomputed_hash:
        print("✅ Hash Verification Successful (Integrity Maintained)")
    else:
        print("❌ Hash Mismatch! Message may be altered.")

    print(f"Signature Verification  : {'✅ Successful' if valid else '❌ Failed'}")
