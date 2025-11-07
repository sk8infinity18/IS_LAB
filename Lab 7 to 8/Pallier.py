from phe import paillier

# Step 1: Generate Paillier public and private keys
public_key, private_key = paillier.generate_paillier_keypair()

# Step 2: Take user input for two integers
a = int(input("Enter the first integer: "))
b = int(input("Enter the second integer: "))

# Step 3: Encrypt both integers
enc_a = public_key.encrypt(a)
enc_b = public_key.encrypt(b)

# Step 4: Perform homomorphic addition (on ciphertexts)
enc_sum = enc_a + enc_b

# Step 5: Print ciphertexts and encrypted sum
print("\n--- Encrypted Values ---")
print(f"Ciphertext of {a}: {enc_a.ciphertext()}")
print(f"Ciphertext of {b}: {enc_b.ciphertext()}")
print(f"Ciphertext of (a + b): {enc_sum.ciphertext()}")

# Step 6: Decrypt the result to verify correctness
decrypted_sum = private_key.decrypt(enc_sum)

# Step 7: Display results
print("\n--- Results ---")
print(f"Decrypted sum: {decrypted_sum}")
print(f"Verification: {a} + {b} = {a + b}")
