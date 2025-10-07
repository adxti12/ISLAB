from Crypto.Util.number import getPrime, inverse, bytes_to_long, long_to_bytes
import base64
import hashlib
from random import randint

# ---------------------------
# Base KMS Interface
# ---------------------------
class BaseKMS:
    def generate_key_pair(self):
        raise NotImplementedError
    def encrypt(self, public_key, message):
        raise NotImplementedError
    def decrypt(self, private_key, ciphertext, **kwargs):
        raise NotImplementedError

# ---------------------------
# Rabin Implementation
# ---------------------------
class RabinKMS(BaseKMS):
    def __init__(self, key_size=1024):
        self.key_size = key_size
    def generate_key_pair(self):
        p = getPrime(self.key_size // 2)
        q = getPrime(self.key_size // 2)
        n = p * q
        return (n,), (p,q)
    def encrypt(self, public_key, plaintext):
        n = public_key[0]
        m_bytes = plaintext.encode()
        m = int.from_bytes(m_bytes, 'big')
        c = pow(m,2,n)
        pt_hash = hashlib.sha256(m_bytes).digest()
        pt_len = len(m_bytes)
        return (base64.b64encode(c.to_bytes((c.bit_length()+7)//8,'big')).decode('utf-8'),
                base64.b64encode(pt_hash).decode('utf-8'),
                pt_len)
    def decrypt(self, private_key, ciphertext, pt_hash=None, pt_len=None):
        p,q = private_key
        c = int.from_bytes(base64.b64decode(ciphertext),'big')
        root_p1 = pow(c,(p+1)//4,p)
        root_p2 = (-root_p1)%p
        root_q1 = pow(c,(q+1)//4,q)
        root_q2 = (-root_q1)%q
        def crt(a1,a2,n1,n2):
            m1 = inverse(n1,n2)
            return (a1 + (a2 - a1)*m1*n1) % (n1*n2)
        roots = [crt(root_p1,root_q1,p,q), crt(root_p1,root_q2,p,q),
                 crt(root_p2,root_q1,p,q), crt(root_p2,root_q2,p,q)]
        for r in roots:
            r_bytes = r.to_bytes((r.bit_length()+7)//8,'big')
            if hashlib.sha256(r_bytes).digest() == base64.b64decode(pt_hash):
                return r_bytes.decode('utf-8')
        return None

# ---------------------------
# ElGamal Implementation
# ---------------------------
class ElGamalKMS(BaseKMS):
    def __init__(self, key_size=256):
        self.key_size = key_size
        self.p = getPrime(self.key_size)
        self.g = 2
    def generate_key_pair(self):
        x = randint(2,self.p-2)
        y = pow(self.g,x,self.p)
        return (y,self.p,self.g), x
    def encrypt(self, public_key, plaintext):
        y,p,g = public_key
        m = int.from_bytes(plaintext.encode(),'big')
        k = randint(2,p-2)
        a = pow(g,k,p)
        b = (m * pow(y,k,p))%p
        return base64.b64encode(a.to_bytes((a.bit_length()+7)//8,'big')).decode(), \
               base64.b64encode(b.to_bytes((b.bit_length()+7)//8,'big')).decode()
    def decrypt(self, private_key, ciphertext_tuple):
        a_enc,b_enc = ciphertext_tuple
        a = int.from_bytes(base64.b64decode(a_enc),'big')
        b = int.from_bytes(base64.b64decode(b_enc),'big')
        p = self.p
        x = private_key
        s = pow(a,x,p)
        m = (b * inverse(s,p)) % p
        return m.to_bytes((m.bit_length()+7)//8,'big').decode()

# ---------------------------
# RSA Implementation
# ---------------------------
class RSAKMS(BaseKMS):
    def __init__(self, key_size=2048):
        self.key_size = key_size
    def generate_key_pair(self):
        e = 65537
        p = getPrime(self.key_size//2)
        q = getPrime(self.key_size//2)
        n = p*q
        phi = (p-1)*(q-1)
        d = inverse(e,phi)
        return (e,n), (d,n)
    def encrypt(self, public_key, plaintext):
        e,n = public_key
        m = bytes_to_long(plaintext.encode())
        c = pow(m,e,n)
        return base64.b64encode(long_to_bytes(c)).decode('utf-8')
    def decrypt(self, private_key, ciphertext, **kwargs):
        d,n = private_key
        c = bytes_to_long(base64.b64decode(ciphertext))
        m = pow(c,d,n)
        return long_to_bytes(m).decode('utf-8')

# ---------------------------
# Central KMS
# ---------------------------
class KeyManagementSystem:
    def __init__(self, scheme='rabin'):
        self.keys = {}
        if scheme=='rabin': self.scheme = RabinKMS()
        elif scheme=='elgamal': self.scheme = ElGamalKMS()
        elif scheme=='rsa': self.scheme = RSAKMS()
        else: raise ValueError("Unsupported scheme")
    def generate_and_store(self, facility_id):
        pub,priv = self.scheme.generate_key_pair()
        self.keys[facility_id] = {'public':pub,'private':priv}
        print(f"Keys stored for {facility_id}")
    def get_keys(self,facility_id):
        return self.keys.get(facility_id,None)
    def revoke(self,facility_id):
        if facility_id in self.keys: del self.keys[facility_id]; print(f"Keys revoked for {facility_id}")
    def encrypt_message(self,facility_id,message):
        keypair = self.get_keys(facility_id)
        if not keypair: return None
        pub = keypair['public']
        return self.scheme.encrypt(pub,message)
    def decrypt_message(self,facility_id,encrypted,**kwargs):
        keypair = self.get_keys(facility_id)
        if not keypair: return None
        priv = keypair['private']
        return self.scheme.decrypt(priv,encrypted,**kwargs)

# ---------------------------
# Example Usage
# ---------------------------
if __name__=="__main__":
    SCHEME = 'rsa'   # Change to 'rabin', 'elgamal', or 'rsa'
    kms = KeyManagementSystem(scheme=SCHEME)
    facility = 'Hospital_X'
    kms.generate_and_store(facility)

    message = "Confidential patient data"

    encrypted = kms.encrypt_message(facility,message)
    print("Encrypted:", encrypted)

    if SCHEME=='rabin':
        decrypted = kms.decrypt_message(facility, encrypted, pt_hash=encrypted[1], pt_len=encrypted[2])
    else:
        decrypted = kms.decrypt_message(facility, encrypted)

    print("Decrypted:", decrypted)
