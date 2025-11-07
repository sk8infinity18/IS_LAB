def custom_hash(input_string):
    # Start with the initial hash value
    hash_value = 5381
    
    for char in input_string:
        # Multiply by 33 and add the ASCII value of the character
        hash_value = ((hash_value * 33) + ord(char)) & 0xFFFFFFFF  # Keep within 32-bit range
        
        # Optional bitwise mixing (example: XOR with shifted version)
        hash_value ^= (hash_value >> 16)
    
    # Ensure final hash is within 32-bit unsigned range
    return hash_value & 0xFFFFFFFF

# Example usage
s = "Hello, World!"
hash_result = custom_hash(s)
print(f"Hash of '{s}' is: {hash_result}")
