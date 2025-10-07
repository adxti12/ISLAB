# Custom Hash Function Implementation
# Based on DJB2 logic, enhanced with bitwise OR and left shift operations for better bit mixing

def hash_function(s):
    # Step 1: Initialize hash with a constant seed (used in DJB2)
    hash_value = 5381
    
    # Step 2: Initialize a helper variable for bitwise OR operations
    # 17 = sum of digits of 5381 → adds extra variability
    current_or = 17

    # Step 3: Run two passes over the input string for better diffusion (mixing)
    for i in range(2):
        # Step 4: Process each character in the string
        for char in s:
            # Multiply hash_value by 33 and add ASCII value of the character
            # This is the core hashing step used in the DJB2 algorithm
            hash_value = (hash_value * 33) + ord(char)
            
            # Step 5: Mix bits further by OR-ing with current_or
            # Then left shift by 4 bits (equivalent to multiplying by 16)
            # This helps spread bits and reduce hash collisions
            hash_value = (hash_value | current_or) << 4
            
            # Step 6: Update current_or to the ASCII value of the current character
            # So the next iteration’s OR operation depends on this character
            current_or = ord(char)

    # Step 7: Keep only the lower 32 bits of the hash value
    # Ensures consistency and prevents integer overflow
    hash_value = hash_value & 0xFFFFFFFF

    # Step 8: Return the final 32-bit hash value
    return hash_value


# Example usage
input_string = "hello"
print(f"Hash value: {hash_function(input_string)}")
