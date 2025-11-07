from Crypto.Random import random

# ElGamal parameters
p = 7919
g = 2
x = 2999  # private key
h = 6465  # public key component

# Encrypt a single integer (ASCII of character)
def encrypt_char(m, p, g, h):
    k = random.randint(1, p-2)
    c1 = pow(g, k, p)
    c2 = (m * pow(h, k, p)) % p
    return (c1, c2)

# Decrypt a single integer
def decrypt_char(cipher, p, x):
    c1, c2 = cipher
    s = pow(c1, x, p)
    s_inv = pow(s, -1, p)
    m = (c2 * s_inv) % p
    return m

# Message to encrypt
message = "Asymmetric Algorithms"

# Encrypt message character by character
ciphertext = [encrypt_char(ord(char), p, g, h) for char in message]
print("Ciphertext:", ciphertext)

# Decrypt message
decrypted_message = ''.join([chr(decrypt_char(c, p, x)) for c in ciphertext])
print("Decrypted message:", decrypted_message)
