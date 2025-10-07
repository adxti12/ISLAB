from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.number import long_to_bytes, bytes_to_long, getPrime
import base64
import hashlib
from random import randint

# ----------------------------
# Key Management System Class
# ----------------------------
class KeyManagementSystem:
    def __init__(self):
        # Dictionary to store keys for each subsystem
        self.keys = {}

    def generate_and_store_key(self, subsystem_id):
        """
        Generates a 2048-bit RSA key pair for the subsystem and stores it.
        """
        private_key, public_key = generate_rsa_key_pair()
        self.keys[subsystem_id] = {'private_key': private_key, 'public_key': public_key}

    def get_key(self, subsystem_id):
        """
        Retrieve the RSA keys for a given subsystem.
        """
        return self.keys.get(subsystem_id, None)

    def revoke_key(self, subsystem_id):
        """
        Delete keys for a subsystem after communication to maintain security.
        """
        if subsystem_id in self.keys:
            del self.keys[subsystem_id]

    def communicate(self, system1_id, system2_id, message):
        """
        Simulate secure communication between two subsystems using:
        1. Diffie-Hellman for shared secret
        2. RSA to encrypt the symmetric key
        3. AES to encrypt the actual message
        """
        # Ensure both subsystems have RSA keys
        if system1_id not in self.keys:
            self.generate_and_store_key(system1_id)
        if system2_id not in self.keys:
            self.generate_and_store_key(system2_id)

        system1_keys = self.get_key(system1_id)
        system2_keys = self.get_key(system2_id)

        # ----------------------------
        # Diffie-Hellman Key Exchange
        # ----------------------------
        p, g = getPrime(1024), 2  # Generate large prime p and base g
        private_key1, public_key1 = generate_dh_key_pair(p, g)  # Sender's DH keys
        private_key2, public_key2 = generate_dh_key_pair(p, g)  # Receiver's DH keys

        # Compute shared secret (both sides should derive the same value)
        shared_secret1 = pow(public_key2, private_key1, p)
        shared_secret2 = pow(public_key1, private_key2, p)
        assert shared_secret1 == shared_secret2

        # ----------------------------
        # Derive AES Symmetric Key
        # ----------------------------
        symmetric_key = derive_key(shared_secret1)

        # ----------------------------
        # Encrypt symmetric key using RSA
        # ----------------------------
        encrypted_symmetric_key = encrypt_rsa(system2_keys['public_key'], symmetric_key)
        decrypted_symmetric_key = decrypt_rsa(system2_keys['private_key'], encrypted_symmetric_key)

        # ----------------------------
        # Encrypt and Decrypt the actual message using AES
        # ----------------------------
        encrypted_message = encrypt_symmetric(decrypted_symmetric_key, message)
        decrypted_message = decrypt_symmetric(decrypted_symmetric_key, encrypted_message)

        # Display results
        print(f"Original message from {system1_id} to {system2_id}: {message}")
        print(f"Encrypted message: {encrypted_message}")
        print(f"Decrypted message at {system2_id}: {decrypted_message}")

        # Revoke keys after communication
        self.revoke_key(system1_id)
        self.revoke_key(system2_id)

# ----------------------------
# RSA Key Generation
# ----------------------------
def generate_rsa_key_pair():
    """
    Generates a 2048-bit RSA key pair.
    Returns (private_key, public_key) as tuples of (d, n) and (e, n)
    """
    key = RSA.generate(2048)
    private_key = (key.d, key.n)
    public_key = (key.e, key.n)
    return private_key, public_key

# ----------------------------
# RSA Encryption/Decryption
# ----------------------------
def encrypt_rsa(public_key, data):
    """
    Encrypt data using RSA public key.
    """
    e, n = public_key
    data_bytes = data
    encrypted_data = pow(bytes_to_long(data_bytes), e, n)
    return base64.b64encode(long_to_bytes(encrypted_data)).decode('utf-8')

def decrypt_rsa(private_key, encrypted_data):
    """
    Decrypt RSA-encrypted data using private key.
    """
    d, n = private_key
    encrypted_data_bytes = base64.b64decode(encrypted_data)
    encrypted_data_int = bytes_to_long(encrypted_data_bytes)
    decrypted_data_int = pow(encrypted_data_int, d, n)
    return long_to_bytes(decrypted_data_int)

# ----------------------------
# AES Symmetric Encryption/Decryption
# ----------------------------
def encrypt_symmetric(key, message):
    """
    Encrypt message using AES (ECB mode).
    Pads message to fit block size and encodes ciphertext in Base64.
    """
    cipher = AES.new(key, AES.MODE_ECB)
    padded_message = pad(message.encode(), AES.block_size)
    ciphertext = cipher.encrypt(padded_message)
    return base64.b64encode(ciphertext).decode('utf-8')

def decrypt_symmetric(key, ciphertext):
    """
    Decrypt AES-encrypted message.
    Unpads the message after decryption.
    """
    cipher = AES.new(key, AES.MODE_ECB)
    decrypted_message = cipher.decrypt(base64.b64decode(ciphertext))
    return unpad(decrypted_message, AES.block_size).decode('utf-8')

# ----------------------------
# Diffie-Hellman Key Exchange
# ----------------------------
def generate_dh_key_pair(p, g):
    """
    Generate DH private and public keys.
    """
    private_key = randint(2, p-2)
    public_key = pow(g, private_key, p)
    return private_key, public_key

def derive_key(shared_secret):
    """
    Derive AES key from DH shared secret using SHA-256.
    """
    shared_secret_bytes = shared_secret.to_bytes((shared_secret.bit_length() + 7) // 8, byteorder='big')
    return hashlib.sha256(shared_secret_bytes).digest()

# ----------------------------
# Main Program
# ----------------------------
if __name__ == "__main__":
    kms = KeyManagementSystem()
    sender = input("Enter sender system ID: ")
    receiver = input("Enter receiver system ID: ")
    message = input("Enter message: ")
    kms.communicate(sender, receiver, message)
