from Crypto.Random import random
from Crypto.Util.number import getPrime, inverse, bytes_to_long, long_to_bytes
import time
import hashlib

# ----------------------------
# ElGamal Cryptosystem Helpers
# ----------------------------
def generate_elgamal_key(bits=256):
    """
    Generates ElGamal public/private key pair.
    Public key: (p, g, y)
    Private key: x
    """
    p = getPrime(bits)
    g = random.randrange(2, p - 1)
    x = random.randrange(1, p - 2)  # private key
    y = pow(g, x, p)  # public key component
    return (p, g, y), x

def elgamal_encrypt(pub, plaintext):
    """
    Encrypt a message using ElGamal.
    plaintext: string
    """
    p, g, y = pub
    m = bytes_to_long(plaintext.encode())
    k = random.randrange(1, p - 2)
    a = pow(g, k, p)
    b = (m * pow(y, k, p)) % p
    return a, b

def elgamal_decrypt(priv, pub, ciphertext):
    """
    Decrypt ElGamal ciphertext.
    """
    x = priv
    p, g, y = pub
    a, b = ciphertext
    s = pow(a, x, p)
    m = (b * inverse(s, p)) % p
    return long_to_bytes(m).decode()

# ----------------------------
# Centralized DRM Key Management
# ----------------------------
class DRMSystem:
    def __init__(self, key_bits=256):
        # Master key
        self.key_bits = key_bits
        self.master_pub, self.master_priv = generate_elgamal_key(key_bits)
        # Storage for content and access control
        self.content_store = {}  # content_id -> encrypted_content
        self.access_control = {}  # content_id -> list of authorized customer_ids
        self.logs = []

    # ----------------------------
    # Content Encryption
    # ----------------------------
    def upload_content(self, content_id, plaintext):
        ciphertext = elgamal_encrypt(self.master_pub, plaintext)
        self.content_store[content_id] = ciphertext
        self.access_control[content_id] = []
        self.logs.append(f"[{time.ctime()}] Content '{content_id}' uploaded and encrypted.")
        print(f"[+] Content '{content_id}' encrypted and stored.")

    # ----------------------------
    # Access Control
    # ----------------------------
    def grant_access(self, content_id, customer_id):
        if content_id in self.access_control:
            self.access_control[content_id].append(customer_id)
            self.logs.append(f"[{time.ctime()}] Granted access to '{customer_id}' for content '{content_id}'.")
            print(f"[+] Access granted to '{customer_id}' for '{content_id}'.")

    def revoke_access(self, content_id, customer_id):
        if content_id in self.access_control and customer_id in self.access_control[content_id]:
            self.access_control[content_id].remove(customer_id)
            self.logs.append(f"[{time.ctime()}] Revoked access from '{customer_id}' for content '{content_id}'.")
            print(f"[+] Access revoked from '{customer_id}' for '{content_id}'.")

    # ----------------------------
    # Customer Decrypt Content
    # ----------------------------
    def customer_decrypt(self, content_id, customer_id):
        if content_id not in self.content_store:
            print(f"[-] Content '{content_id}' not found.")
            return None
        if customer_id not in self.access_control.get(content_id, []):
            print(f"[-] Customer '{customer_id}' not authorized for '{content_id}'.")
            return None
        ciphertext = self.content_store[content_id]
        plaintext = elgamal_decrypt(self.master_priv, self.master_pub, ciphertext)
        self.logs.append(f"[{time.ctime()}] Customer '{customer_id}' decrypted content '{content_id}'.")
        return plaintext

    # ----------------------------
    # Key Revocation & Renewal
    # ----------------------------
    def revoke_master_key(self):
        self.master_pub, self.master_priv = None, None
        self.logs.append(f"[{time.ctime()}] Master key revoked.")
        print("[!] Master key revoked!")

    def renew_master_key(self):
        self.master_pub, self.master_priv = generate_elgamal_key(self.key_bits)
        self.logs.append(f"[{time.ctime()}] Master key renewed.")
        print("[+] Master key renewed.")

    # ----------------------------
    # Auditing / Logging
    # ----------------------------
    def print_logs(self):
        print("\n=== DRM System Logs ===")
        for log in self.logs:
            print(log)

# ----------------------------
# Demo Run
# ----------------------------
if __name__ == "__main__":
    drm = DRMSystem(key_bits=256)

    # Upload content
    drm.upload_content("ebook_001", "Python Cryptography Guide")
    drm.upload_content("movie_001", "Space Adventure 2077")

    # Grant access
    drm.grant_access("ebook_001", "customer_A")
    drm.grant_access("movie_001", "customer_B")

    # Customer tries to decrypt
    print("\n[*] Customer 'customer_A' decrypting ebook_001...")
    print(drm.customer_decrypt("ebook_001", "customer_A"))

    print("\n[*] Customer 'customer_B' decrypting movie_001...")
    print(drm.customer_decrypt("movie_001", "customer_B"))

    # Revoke access
    drm.revoke_access("ebook_001", "customer_A")
    print("\n[*] Customer 'customer_A' decrypting ebook_001 after revocation...")
    print(drm.customer_decrypt("ebook_001", "customer_A"))

    # Key revocation and renewal
    drm.revoke_master_key()
    drm.renew_master_key()

    # Print logs
    drm.print_logs()
