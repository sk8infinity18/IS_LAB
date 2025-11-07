import hashlib
import time

# Custom hash function (like DJB2 variant)
def custom_hash(input_string):
    hash_value = 5381
    for char in input_string:
        hash_value = ((hash_value * 33) + ord(char)) & 0xFFFFFFFF
        hash_value ^= (hash_value >> 16)
    return hex(hash_value & 0xFFFFFFFF)[2:]  # return hex string

# Function to compute hash based on user choice
def compute_hash(text, method):
    start_time = time.time()
    
    # Hash selection
    if method == "normal":
        hash_value = custom_hash(text)
    elif method == "md5":
        hash_value = hashlib.md5(text.encode()).hexdigest()
    elif method == "sha1":
        hash_value = hashlib.sha1(text.encode()).hexdigest()
    elif method == "sha224":
        hash_value = hashlib.sha224(text.encode()).hexdigest()
    elif method == "sha256":
        hash_value = hashlib.sha256(text.encode()).hexdigest()
    elif method == "sha384":
        hash_value = hashlib.sha384(text.encode()).hexdigest()
    elif method == "sha512":
        hash_value = hashlib.sha512(text.encode()).hexdigest()
    elif method == "sha3_224":
        hash_value = hashlib.sha3_224(text.encode()).hexdigest()
    elif method == "sha3_256":
        hash_value = hashlib.sha3_256(text.encode()).hexdigest()
    elif method == "sha3_384":
        hash_value = hashlib.sha3_384(text.encode()).hexdigest()
    elif method == "sha3_512":
        hash_value = hashlib.sha3_512(text.encode()).hexdigest()
    elif method == "blake2b":
        hash_value = hashlib.blake2b(text.encode()).hexdigest()
    else:
        return None, 0

    end_time = time.time()
    time_taken = end_time - start_time
    return hash_value, time_taken

# Verification function
def verify_hash(original_text, stored_hash, method):
    recomputed_hash, _ = compute_hash(original_text, method)
    print("\nVerifying hash...")
    if recomputed_hash == stored_hash:
        print("✅ Verification successful! Hashes match.")
    else:
        print("❌ Verification failed! Hash mismatch.")

# Main program
if __name__ == "__main__":
    text = input("Enter the text to hash: ")
    
    print("\nChoose hashing method:")
    print("1. Normal custom hash")
    print("2. MD5")
    print("3. SHA-1")
    print("4. SHA-224")
    print("5. SHA-256")
    print("6. SHA-384")
    print("7. SHA-512")
    print("8. SHA3-224")
    print("9. SHA3-256")
    print("10. SHA3-384")
    print("11. SHA3-512")
    print("12. BLAKE2b")
    
    choice = input("Enter choice (1-12): ")
    
    methods = {
        "1": "normal",
        "2": "md5",
        "3": "sha1",
        "4": "sha224",
        "5": "sha256",
        "6": "sha384",
        "7": "sha512",
        "8": "sha3_224",
        "9": "sha3_256",
        "10": "sha3_384",
        "11": "sha3_512",
        "12": "blake2b"
    }
    
    method = methods.get(choice)
    if not method:
        print("Invalid choice!")
    else:
        hash_value, time_taken = compute_hash(text, method)
        print(f"\nHash using {method.upper()}: {hash_value}")
        print(f"Time taken: {time_taken:.8f} seconds")

        # Simulate local hash verification
        verify_hash(text, hash_value, method)
