import hashlib
import time

# Custom hash function (like DJB2)
def custom_hash(input_string):
    hash_value = 5381
    for char in input_string:
        hash_value = ((hash_value * 33) + ord(char)) & 0xFFFFFFFF
        hash_value ^= (hash_value >> 16)
    return hash_value & 0xFFFFFFFF

# Function to compute hash based on user choice
def compute_hash(text, method):
    start_time = time.time()
    
    if method == "normal":
        hash_value = custom_hash(text)
    elif method == "md5":
        hash_value = hashlib.md5(text.encode()).hexdigest()
    elif method == "sha1":
        hash_value = hashlib.sha1(text.encode()).hexdigest()
    elif method == "sha256":
        hash_value = hashlib.sha256(text.encode()).hexdigest()
    elif method == "sha512":
        hash_value = hashlib.sha512(text.encode()).hexdigest()
    else:
        return None, 0
    
    end_time = time.time()
    time_taken = end_time - start_time
    return hash_value, time_taken

# Main program
if __name__ == "__main__":
    methods = {
        "1": "normal",
        "2": "md5",
        "3": "sha1",
        "4": "sha256",
        "5": "sha512"
    }
    
    print("Hashing Program (Custom, MD5, SHA-1, SHA-256, SHA-512)")
    
    while True:
        text = input("\nEnter text to hash (or 'exit' to quit): ")
        if text.lower() == "exit":
            print("Exiting program.")
            break
        
        print("\nChoose hashing method:")
        print("1. Normal custom hash")
        print("2. MD5")
        print("3. SHA-1")
        print("4. SHA-256")
        print("5. SHA-512")
        
        choice = input("Enter choice (1-5): ")
        method = methods.get(choice)
        
        if not method:
            print("Invalid choice! Try again.")
            continue
        
        hash_value, time_taken = compute_hash(text, method)
        print("\n" + "-"*50)
        print(f"Text           : {text}")
        print(f"Hash method    : {method.upper()}")
        print(f"Hash value     : {hash_value}")
        print(f"Time taken     : {time_taken:.8f} seconds")
        print("-"*50)
