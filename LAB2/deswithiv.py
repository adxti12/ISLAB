from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# Step 1: Define DES key and message
key = b'A1B2C3D4'          # 8-byte key for DES
message = "Confidential Data"

# Step 2: Generate an IV (Initialization Vector)
iv = get_random_bytes(8)   # DES block size = 8 bytes

# Step 3: Create DES cipher in CBC mode with IV
cipher = DES.new(key, DES.MODE_CBC, iv)

# Step 4: Encrypt the message
plaintext_padded = pad(message.encode(), DES.block_size)
ciphertext = cipher.encrypt(plaintext_padded)
print(f"Ciphertext (hex): {ciphertext.hex()}")
print(f"IV (hex): {iv.hex()}")

# Step 5: Decrypt the message
# You must use the **same IV** for decryption
decipher = DES.new(key, DES.MODE_CBC, iv)
decrypted_padded = decipher.decrypt(ciphertext)
decrypted_message = unpad(decrypted_padded, DES.block_size).decode()
print(f"Decrypted Message: {decrypted_message}")
