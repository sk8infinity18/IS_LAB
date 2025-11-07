import random

# Function for modular exponentiation
def mod_exp(base, exp, mod):
    return pow(base, exp, mod)

# Generate ElGamal keys
def generate_keys(p, g):
    x = random.randint(2, p - 2)  # Private key
    h = mod_exp(g, x, p)          # Public key component
    return (p, g, h), x           # Public key, Private key

# Encrypt message
def encrypt_message(message, public_key):
    p, g, h = public_key
    encrypted = []

    for char in message:
        m = ord(char)  # Convert character to integer
        y = random.randint(1, p - 2)   # Random ephemeral key
        c1 = mod_exp(g, y, p)
        s = mod_exp(h, y, p)
        c2 = (m * s) % p
        encrypted.append((c1, c2))
    return encrypted

# Decrypt ciphertext
def decrypt_message(ciphertext, private_key, p):
    decrypted = ""
    for c1, c2 in ciphertext:
        s = mod_exp(c1, private_key, p)
        # modular inverse of s mod p
        s_inv = pow(s, -1, p)
        m = (c2 * s_inv) % p
        decrypted += chr(m)
    return decrypted

# -------- MAIN PROGRAM --------
if __name__ == "__main__":
    # Example safe prime and generator (small for demo)
    p = 30803   # prime number
    g = 2       # primitive root

    # Generate keys
    public_key, private_key = generate_keys(p, g)
    print("Public Key (p, g, h):", public_key)
    print("Private Key (x):", private_key)

    # Take user input
    msg = input("\nEnter message to encrypt: ")
    print("Original Message:", msg)

    # Encrypt
    ciphertext = encrypt_message(msg, public_key)
    print("\nCiphertext:", ciphertext)

    # Decrypt
    decrypted_msg = decrypt_message(ciphertext, private_key, p)
    print("\nDecrypted Message:", decrypted_msg)
