import time
import matplotlib.pyplot as plt
from Crypto.Cipher import DES, AES
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes

# --- Step 1: Define messages ---
messages = [
    b"This is message 1",
    b"This is message 2, slightly longer",
    b"Message 3: Data Encryption Standard",
    b"Message 4: Advanced Encryption Standard (AES)",
    b"Message 5: Performance testing of DES and AES algorithms"
]

# --- Step 2: Define keys ---
key_des = b"8bytekey"  # DES: 8 bytes
key_aes_128 = get_random_bytes(16)  # 16 bytes = 128 bits
key_aes_192 = get_random_bytes(24)  # 24 bytes = 192 bits
key_aes_256 = get_random_bytes(32)  # 32 bytes = 256 bits

# --- Step 3: Define modes to test ---
from Crypto.Cipher import AES, DES
modes = {
    "ECB": AES.MODE_ECB,
    "CBC": AES.MODE_CBC,
    "CFB": AES.MODE_CFB,
    "OFB": AES.MODE_OFB
}

# --- Step 4: Helper function to measure encryption time ---
def measure_encryption_time(algorithm, key, mode, messages):
    times = []
    for msg in messages:
        iv = get_random_bytes(8 if algorithm == "DES" else 16)
        cipher = None
        if algorithm == "DES":
            if mode == DES.MODE_ECB:
                cipher = DES.new(key, mode)
            else:
                cipher = DES.new(key, mode, iv)
        else:
            if mode == AES.MODE_ECB:
                cipher = AES.new(key, mode)
            else:
                cipher = AES.new(key, mode, iv)
        
        padded = pad(msg, cipher.block_size)
        start = time.perf_counter()
        cipher.encrypt(padded)
        end = time.perf_counter()
        times.append(end - start)
    return sum(times) / len(times)  # average encryption time

# --- Step 5: Perform tests and collect results ---
results = {
    "DES": {},
    "AES-128": {},
    "AES-192": {},
    "AES-256": {}
}

for mode_name, mode_value in modes.items():
    results["DES"][mode_name] = measure_encryption_time("DES", key_des, mode_value, messages)
    results["AES-128"][mode_name] = measure_encryption_time("AES", key_aes_128, mode_value, messages)
    results["AES-192"][mode_name] = measure_encryption_time("AES", key_aes_192, mode_value, messages)
    results["AES-256"][mode_name] = measure_encryption_time("AES", key_aes_256, mode_value, messages)

# --- Step 6: Plot results ---
plt.figure(figsize=(10,6))
modes_list = list(modes.keys())
x = range(len(modes_list))

plt.plot(x, [results["DES"][m] for m in modes_list], marker='o', label="DES")
plt.plot(x, [results["AES-128"][m] for m in modes_list], marker='o', label="AES-128")
plt.plot(x, [results["AES-192"][m] for m in modes_list], marker='o', label="AES-192")
plt.plot(x, [results["AES-256"][m] for m in modes_list], marker='o', label="AES-256")

plt.xticks(x, modes_list)
plt.xlabel("Mode of Operation")
plt.ylabel("Average Encryption Time (seconds)")
plt.title("DES vs AES (128, 192, 256-bit) Encryption Time Comparison")
plt.legend()
plt.grid(True)
plt.show()

# --- Step 7: Print comparison table ---
print("\n=== Encryption Time Comparison (Average per 5 messages) ===")
for algo, mode_data in results.items():
    for mode, t in mode_data.items():
        print(f"{algo:8s} | {mode:4s} | {t:.8f} sec")
