# server.py (BOB)
import socket
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# -----------------------------
# RSA Key Generation (Server / Bob)
# -----------------------------
bob_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
bob_public_key = bob_private_key.public_key()

# Pre-shared: Alice's public key (for demo, generated here)
alice_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
alice_public_key = alice_private_key.public_key()

# -----------------------------
# Server Socket Setup
# -----------------------------
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(('localhost', 5000))
server.listen(1)
print("Server listening on port 5000...")

conn, addr = server.accept()
print(f"Connected by {addr}")

# -----------------------------
# Receive message from client (Alice)
# -----------------------------
data = conn.recv(4096)
msg_alice, signature_alice = data.split(b'|SIGN|')
msg_alice = msg_alice.strip()
signature_alice = signature_alice.strip()

# Verify Alice's signature
try:
    alice_public_key.verify(
        signature_alice,
        msg_alice,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("Server verified Alice's message ✅:", msg_alice.decode())
except:
    print("Verification failed ❌")

# -----------------------------
# Server sends a message to client
# -----------------------------
msg_bob = b"Hello Alice, this is Bob."
signature_bob = bob_private_key.sign(
    msg_bob,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)
conn.send(msg_bob + b'|SIGN|' + signature_bob)

conn.close()
