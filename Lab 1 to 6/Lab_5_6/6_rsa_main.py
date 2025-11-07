from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# ===========================
# RSA KEY GENERATION
# ===========================

# Alice's keys
alice_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
alice_public_key = alice_private_key.public_key()

# Bob's keys
bob_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
bob_public_key = bob_private_key.public_key()

# ===========================
# MESSAGE INPUT
# ===========================
msg_alice = input("Alice, enter your message: ").encode()
msg_bob = input("Bob, enter your message: ").encode()

# ===========================
# ALICE SIGNS AND BOB VERIFIES
# ===========================
alice_signature = alice_private_key.sign(
    msg_alice,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

print("\nAlice's RSA Signature (hex):", alice_signature.hex())

# Bob verifies Alice's signature
try:
    alice_public_key.verify(
        alice_signature,
        msg_alice,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("Bob verified Alice's message ✅")
except:
    print("Verification failed ❌")

# ===========================
# BOB SIGNS AND ALICE VERIFIES
# ===========================
bob_signature = bob_private_key.sign(
    msg_bob,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

print("\nBob's RSA Signature (hex):", bob_signature.hex())

# Alice verifies Bob's signature
try:
    bob_public_key.verify(
        bob_signature,
        msg_bob,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("Alice verified Bob's message ✅")
except:
    print("Verification failed ❌")
