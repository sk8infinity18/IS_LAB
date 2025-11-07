from hashlib import sha256
import hmac
import random

# --------------------
# Diffie-Hellman Parameters
# --------------------
p = 23       # large prime in real scenario
g = 5        # primitive root modulo p

# Alice's private key
a = random.randint(1, p-2)
A = pow(g, a, p)  # Alice's public value

# Bob's private key
b = random.randint(1, p-2)
B = pow(g, b, p)  # Bob's public value

# --------------------
# Shared Secret
# --------------------
# Alice computes shared secret
s_alice = pow(B, a, p)

# Bob computes shared secret
s_bob = pow(A, b, p)

assert s_alice == s_bob  # Both get the same shared secret
shared_key = s_alice.to_bytes(32, 'big')

# --------------------
# Alice sends message with HMAC
# --------------------
msg_alice = input("Alice, enter your message: ").encode()

alice_hmac = hmac.new(shared_key, msg_alice, sha256).hexdigest()
print("\nAlice's HMAC:", alice_hmac)

# --------------------
# Bob verifies HMAC
# --------------------
msg_received = msg_alice  # assume message transmitted
bob_hmac = hmac.new(shared_key, msg_received, sha256).hexdigest()

if bob_hmac == alice_hmac:
    print("Bob verified Alice's message ✅")
else:
    print("Verification failed ❌")

# --------------------
# Bob sends message with HMAC
# --------------------
msg_bob = input("\nBob, enter your message: ").encode()

bob_hmac = hmac.new(shared_key, msg_bob, sha256).hexdigest()
print("\nBob's HMAC:", bob_hmac)

# --------------------
# Alice verifies HMAC
# --------------------
msg_received = msg_bob
alice_hmac_check = hmac.new(shared_key, msg_received, sha256).hexdigest()

if alice_hmac_check == bob_hmac:
    print("Alice verified Bob's message ✅")
else:
    print("Verification failed ❌")
