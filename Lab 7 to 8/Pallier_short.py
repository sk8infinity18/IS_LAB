from phe import paillier

# Helper function to shorten long ciphertexts
def short_ciphertext(ciphertext, length=20):
    c_str = str(ciphertext)
    if len(c_str) > length:
        return c_str[:10] + "..." + c_str[-10:]
    return c_str

# Step 1: Generate Paillier key pair
public_key, private_key = paillier.generate_paillier_keypair()

print("Public key: ", public_key)
print("Private key: ", private_key)

# Step 2: Take user input
a = int(input("Enter the first integer: "))
b = int(input("Enter the second integer: "))

# Step 3: Encrypt integers
enc_a = public_key.encrypt(a)
enc_b = public_key.encrypt(b)

# Step 4: Perform homomorphic addition
enc_sum = enc_a + enc_b

# Step 5: Print ciphertexts (shortened)
print("\n--- Encrypted Values ---")
print(f"Ciphertext of {a}: {short_ciphertext(enc_a.ciphertext())}")
print(f"Ciphertext of {b}: {short_ciphertext(enc_b.ciphertext())}")
print(f"Ciphertext of (a + b): {short_ciphertext(enc_sum.ciphertext())}")

# Step 6: Decrypt result
decrypted_sum = private_key.decrypt(enc_sum)

# Step 7: Display results
print("\n--- Results ---")
print(f"Decrypted sum: {decrypted_sum}")
print(f"Verification: {a} + {b} = {a + b}")
