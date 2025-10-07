from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

# Step 1: Define the key and message
key = b'0123456789ABCDEF'  # 16-byte key for AES-128
message = "Sensitive Information"

# Step 2: Create AES cipher in CTR mode with a random nonce
cipher = AES.new(key, AES.MODE_CTR)
nonce = cipher.nonce  # Auto-generated nonce (unique per encryption)

# Step 3: Encrypt the message
plaintext_padded = pad(message.encode(), AES.block_size)
ciphertext = cipher.encrypt(plaintext_padded)
print(f"Ciphertext (hex): {ciphertext.hex()}")
print(f"Nonce (hex): {nonce.hex()}")

# Step 4: Decrypt the message using the same key and nonce
decipher = AES.new(key, AES.MODE_CTR, nonce=nonce)
decrypted_padded = decipher.decrypt(ciphertext)
decrypted_message = unpad(decrypted_padded, AES.block_size).decode()
print(f"Decrypted Message: {decrypted_message}")
