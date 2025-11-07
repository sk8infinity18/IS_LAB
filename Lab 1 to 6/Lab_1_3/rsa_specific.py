from Crypto.Util.number import bytes_to_long, long_to_bytes

# RSA keys
n = 323
e = 5
d = 173

# Print keys
print("Public Key (n, e):", (n, e))
print("Private Key (n, d):", (n, d))

# Message to encrypt
message = "Cryptographic Protocols"
print("\nOriginal Message:", message)

# Character-by-character encryption
ciphertext = [pow(ord(char), e, n) for char in message]
print("\nCiphertext:", ciphertext)

# Character-by-character decryption
decrypted_message = ''.join([chr(pow(c, d, n)) for c in ciphertext])
print("\nDecrypted Message:", decrypted_message)
