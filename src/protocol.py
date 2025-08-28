# פרוטוקול תקשורת מוצפן עם DH ו-RSA + נונס

import random
from hashlib import sha256

from sympy import isprime, mod_inverse
import os

# פרמטרים קבועים פשוטים עבור DH
P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1 # ערך מתוך הקבוצה RFC 3526 Group 5 - בטיחותי
G = 2

# יוצר מפתחות DH
def generate_dh_keypair():
    private = random.randint(2, P - 2) # מספר רנדומלי בין 2 ל- P-2
    public = pow(G, private, P) # (G ^ private) % P
    return private, public

# מחשב מפתח משותף בעזרת DH
def compute_dh_shared_key(other_public, my_private):
    return pow(other_public, my_private, P) # (other_public ^ my_private) % P

# חותם על ה-hash
def rsa_sign(digest: bytes, private_key: tuple):
    d, n = private_key
    m = int.from_bytes(digest, 'big') # ההודעה כ-int
    sig = pow(m, d, n) # (m ^ d) % n = החתימה
    # מספר הבתים הדרושים לייצוג n (עיגול כלפי מעלה)
    sig_len = (n.bit_length() + 7) // 8
    return sig.to_bytes(sig_len, 'big') # המרת החתימה למחרוזת

# הפעולה ההפוכה - מאמת את החתימה מול ה-hash
def rsa_verify(signature: bytes, digest: bytes, public_key: tuple):
    e, n = public_key
    sig = int.from_bytes(signature, 'big')
    decrypted = pow(sig, e, n) # (sig ^ e ) % n = ההודעה
    digest_len = len(digest)
    return decrypted.to_bytes(digest_len, 'big') == digest

# יוצר מפתחות RSA
def generate_rsa_keypair():
    while True:
        # מספרים רנדומליים באורך 512 ביט
        p = random.getrandbits(512)
        q = random.getrandbits(512)

        # בדיקה שהם ראשוניים
        if isprime(p) and isprime(q):
            break
    n = p * q
    phi_n = (p - 1) * (q - 1)
    e = 65537 # המעריך הציבורי - ערך מקובל לשימוש
    d = mod_inverse(e, phi_n) # (e^(-1)) % phi_n
    return (d, n), (e, n) # private, public

# קורא את אורך ההודעה ומחזיר אותה
def recv_with_length(sock):
    length_data = sock.recv(2) # קורא את אורך ההודעה (2 הבתים הראשונים)
    if len(length_data) < 2:
        raise ConnectionError("Connection closed or length field corrupted.")
    length = int.from_bytes(length_data, 'big') # המרת האורך ל-int
    data = b''
    while len(data) < length: # קורא את ההודעה מהסוקט עד לאורך ההודעה
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Incomplete data received.")
        data += chunk
    return data

# שולח הודעה עם תוספת אורך
def send_with_length(sock, data: bytes):
    try:
        # מוסיף את אורך ההודעה לתחילתה (ב-2 הבתים הראשונים)
        length = len(data).to_bytes(2, 'big')
        sock.sendall(length + data) # שולח את ההודעה עם האורך
    except Exception:
        pass

# בונה פקטה מוצפנת עם AES בתבנית nonce::plaintext||signature
def build_message(nonce, plaintext, iv, aes, private_key):
    plaintext_with_nonce = f"{nonce}::{plaintext}".encode()
    digest = sha256(plaintext_with_nonce).digest() # מחשב hash
    signature = rsa_sign(digest, private_key) # חותם על ה-hash
    message = plaintext_with_nonce + b'||' + signature
    encrypted_message = aes.encrypt_cbc(message, iv) # מצפין את ההודעה עם החתימה והנונס
    return encrypted_message