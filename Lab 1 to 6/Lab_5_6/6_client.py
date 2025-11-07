# client.py (Alice)
import socket
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

# -----------------------------
# Pre-shared RSA Keys
# -----------------------------
# Client (Alice) private key
alice_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
alice_public_key = alice_private_key.public_key()

# Server (Bob) public key (for demo)
bob_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
bob_public_key = bob_private_key.public_key()

# -----------------------------
# Client Socket Setup
# -----------------------------
client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(('localhost', 5000))

# -----------------------------
# Send message to server
# -----------------------------
msg_alice = b"Hi Bob, this is Alice."
signature_alice = alice_private_key.sign(
    msg_alice,
    padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH
    ),
    hashes.SHA256()
)

client.send(msg_alice + b'|SIGN|' + signature_alice)

# -----------------------------
# Receive message from server
# -----------------------------
data = client.recv(4096)
msg_bob, signature_bob = data.split(b'|SIGN|')
msg_bob = msg_bob.strip()
signature_bob = signature_bob.strip()

# Verify Bob's signature
try:
    bob_public_key.verify(
        signature_bob,
        msg_bob,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    print("Client verified Bob's message ✅:", msg_bob.decode())
except:
    print("Verification failed ❌")

client.close()
