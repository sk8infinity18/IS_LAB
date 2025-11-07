import hashlib
import random
import string
import time

# Function to generate random strings
def generate_random_strings(n, length_range=(5, 15)):
    strings = []
    for _ in range(n):
        length = random.randint(*length_range)
        rand_str = ''.join(random.choices(string.ascii_letters + string.digits, k=length))
        strings.append(rand_str)
    return strings

# Function to compute hash
def compute_hash(data, algorithm='md5'):
    if algorithm == 'md5':
        return hashlib.md5(data.encode()).hexdigest()
    elif algorithm == 'sha1':
        return hashlib.sha1(data.encode()).hexdigest()
    elif algorithm == 'sha256':
        return hashlib.sha256(data.encode()).hexdigest()
    else:
        raise ValueError("Unsupported algorithm")

# Function to detect collisions
def detect_collisions(hash_list):
    seen = set()
    collisions = set()
    for h in hash_list:
        if h in seen:
            collisions.add(h)
        else:
            seen.add(h)
    return collisions

# Generate dataset of random strings (50 to 100 strings)
dataset_size = random.randint(50, 100)
data_strings = generate_random_strings(dataset_size, length_range=(5, 15))
print(f"Generated {dataset_size} random strings.")

# Hash algorithms to test
algorithms = ['md5', 'sha1', 'sha256']

# Store results
results = {}

for algo in algorithms:
    start_time = time.time()
    
    # Compute hashes
    hashes = [compute_hash(s, algo) for s in data_strings]
    
    end_time = time.time()
    time_taken = end_time - start_time
    
    # Detect collisions
    collisions = detect_collisions(hashes)
    
    results[algo] = {
        'time': time_taken,
        'collisions': collisions,
        'collision_count': len(collisions)
    }

# Display results
print("\nHashing Performance and Collision Analysis:\n")
for algo in algorithms:
    print(f"{algo.upper()}:")
    print(f"  Time taken: {results[algo]['time']:.6f} seconds")
    print(f"  Collisions detected: {results[algo]['collision_count']}")
    if results[algo]['collision_count'] > 0:
        print(f"  Colliding hashes: {results[algo]['collisions']}")
    print()
