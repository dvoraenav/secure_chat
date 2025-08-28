# קוד שרת שמתווך בין לקוחות
# כולל הצפנת הודעות ואימות זהות
# סוגר חיבור במקרה של חוסר שימוש מעל 5 דקות

import socket
import threading
import secrets
import time
from aes import AES
from protocol import (
    generate_dh_keypair, compute_dh_shared_key,
    generate_rsa_keypair, rsa_verify,send_with_length,recv_with_length
)
from hashlib import sha256
from collections import deque

HOST = '127.0.0.1'
PORT = 8080

TIMEOUT_SECONDS = 300  #  זמן המתנה לפני ניתוק לקוח - 5 דקות
PRIVATE_KEY, PUBLIC_KEY = generate_rsa_keypair()
clients = {}  # socket -> {name, aes, blocked, last_seen}
names = {}    # name -> socket
lock = threading.Lock()
emoji_dict = {
                    ":smile:": "😄",
                    ":heart:": "❤️",
                    ":thumbsup:": "👍",
                    ":sad:": "😢",
                    ":hug:": "🤗",
                    ":angry:": "😠",
                    ":cool:": "😎"
                }
help_text = ("""Available commands:
MSG <user> <message> - Send private message
BROADCAST <message> - Send message to all users
BLOCK <user> - Block a user
UNBLOCK <user> - Unblock a user
LAST <user> - Show how long ago user was last seen
EMOJI - Show available emojis
HELP - Show this help message
EXIT - Disconnect""")

# מחליף מחרוזות אימוג'ים באימוג'ים
def replace_emojis(text: str) -> str:
    for code, emoji in emoji_dict.items():
        text = text.replace(code, emoji)
    return text

# שולח הודעות ברודקאסט
def broadcast_message(sender_name, message):
    for name, sock in names.items():
        if name != sender_name and sender_name not in clients[sock]['blocked']:
            encrypted_send(sock, f"[BROADCAST from {sender_name}]: {message}")

# שולח תשובה מוצפנת ללקוח
def encrypted_send(sock, message: str):
    aes = clients[sock]['aes']
    plaintext = message.encode()
    iv = secrets.token_bytes(16)
    ciphertext = aes.encrypt_cbc(plaintext, iv)
    send_with_length(sock, iv)
    send_with_length(sock, ciphertext)

# פותח חיבור מוצפן מול הלקוח
def connection(conn):
    # DH מפתח
    server_private, server_public = generate_dh_keypair()
    client_public = int.from_bytes(conn.recv(256), 'big')
    conn.sendall(server_public.to_bytes(256, 'big'))
    shared_key = compute_dh_shared_key(client_public, server_private)
    # AES CBC מהמפתח
    key_bytes = shared_key.to_bytes(32, 'big')[:16]
    aes = AES(key_bytes)
    # Receive RSA public key
    e = int.from_bytes(recv_with_length(conn), 'big')
    n = int.from_bytes(recv_with_length(conn), 'big')
    rsa_pub = (e, n)
    return conn, aes, rsa_pub

# מטפל בבקשת התחברות
def handle_name(conn, text):
    name = text[5:].strip()
    with lock:
        # אם השם הזה כבר קיים - שולח הודעת שגיאה
        if name in names:
            encrypted_send(conn, "ERROR: Name already taken.")
        # אחרת - מוסיף אותו לרשימת הלקוחות
        else:
            clients[conn]['name'] = name
            names[name] = conn
            encrypted_send(conn, f"Name set to {name}.")

            # שלח לכולם את רשימת המשתמשים (לעדכון השם החדש)
            name_list = ", ".join(names.keys())
            for sock in clients:
                try:
                    encrypted_send(sock, f"Connected users: {name_list}")
                except:
                    pass  # אם שגיאה, פשוט דלג

# מטפל בבקשה לקבלת רשימת המשתמשים
def handle_get_names(conn):
    with lock:
        name_list = ", ".join(names.keys())
    encrypted_send(conn, f"Connected users: {name_list}")

# מטפל בבקשה לשליחת הודעת אישית
def handle_msg(conn, parts):
    temp, dest_name, msg = parts
    # המרה של אימוג'ים במידה ויש
    for code, emoji in emoji_dict.items():
        msg = msg.replace(code, emoji)
    with lock:
        # אם משתמש היעד לא קיים - שולח הודעת שגיאה
        if dest_name not in names:
            encrypted_send(conn, f"ERROR: User {dest_name} not found.")
        # אם משתמש היעד ברשימת החסומים - שולח הודעת שגיאה
        elif clients[conn]['name'] in clients[names[dest_name]]['blocked']:
            encrypted_send(conn, f"Cannot send message. {dest_name} has blocked you.")
        # אחרת - שולח את ההודעה למשתמש היעד
        else:
            encrypted_send(names[dest_name], f"[Private from {clients[conn]['name']}]: {msg}")

# מטפל בבקשה לשליחת הודעת broadcast
def handle_broadcast(conn, text):
    msg = text[10:]
    broadcast_message(clients[conn]['name'], msg)

# מטפל בבקשה לחסימת משתמש
def handle_block(conn, text):
    name = text[6:].strip()
    clients[conn]['blocked'].add(name)
    encrypted_send(conn, f"Blocked {name}.")

# מטפל בבקשה להסרת חסימת משתמש
def handle_unblock(conn, text):
    name = text[8:].strip()
    clients[conn]['blocked'].discard(name)
    encrypted_send(conn, f"Unblocked {name}.")

# מטפל בבקשת "נראה לאחרונה"
def handle_last(conn, text):
    target = text[5:].strip()
    with lock:
        # מחפש את המשתמש המבוקש
        found = False
        for sock in clients:
            if clients[sock]['name'] == target:
                # מחשב את זמן הנראות האחרון
                ts = clients[sock]['last_seen']
                delta = time.time() - ts
                # שולח בחזרה למבקש
                encrypted_send(conn, f"{target} last seen {int(delta)} seconds ago.")
                found = True
        if not found:
            encrypted_send(conn, f"{target} not found.")

# מטפל בבקשה לקבלת רשימת האימוג'ים
def handle_emoji(conn):
    # ממיר את המילון למחרוזת
    emoji_list = "\n".join([f"{k} => {v}" for k, v in emoji_dict.items()])
    encrypted_send(conn, f"Available emojis:\n{emoji_list}")

# מנהל את התקשורת עם הלקוח
def handle_client(conn, addr):
    try:
        #פותח חיבור מוצפן
        conn, aes, rsa_pub = connection(conn)
        # הגדרת טיימר על הסוקט
        conn.settimeout(TIMEOUT_SECONDS)
        # נעילה (כי יש תהליכונים)
        with lock:
            clients[conn] = {
                'name': None,
                'aes': aes,
                'blocked': set(),
                'rsa': rsa_pub,
                'last_seen': time.time(),
                'nonces': deque(maxlen=1000)
            }

        # מחכה לבקשות מהלקוח
        while True:
            # מפענח את ההודעה
            try:
                iv = recv_with_length(conn)
                ciphertext = recv_with_length(conn)
            except socket.timeout:  # ניתוק אוטומטי לאחר חוסר פעילות
                encrypted_send(conn, "Disconnected due to inactivity.")
                break
            plaintext_sig = aes.decrypt_cbc(ciphertext, iv)

            # מפריד בין ההודעה לחתימה
            try:
                plaintext, signature = plaintext_sig.rsplit(b'||', 1)
            except ValueError:
                encrypted_send(conn, "ERROR: Malformed message (missing signature).")
                return

            # מאמת חתימה
            digest = sha256(plaintext).digest()
            if not rsa_verify(signature, digest, clients[conn]['rsa']):
                encrypted_send(conn, "ERROR: Signature verification failed.")
                return

            # מפענח בקשה ומנקה רווחים
            text = plaintext.decode().strip()

            # מפריד בין הבקשה לנונס
            try:
                nonce, text = text.split("::", 1)
            except ValueError:
                encrypted_send(conn, "ERROR: Missing nonce or malformed message.")
                continue

            # מאמת נונס
            with lock:
                if nonce in clients[conn]['nonces']:
                    encrypted_send(conn, "ERROR: Replayed message detected.")
                    continue
                clients[conn]['nonces'].append(nonce)

            # מעדכן זמן "נראה לאחרונה" (מתי שלח בקשה לשרת לאחרונה)
            with lock:
                clients[conn]['last_seen'] = time.time()

            # טיפול בבקשה עצמה
            # אם זאת בקשת התחברות
            if text.startswith("NAME "):
                handle_name(conn, text)

            # אם זא בקשה לקבל את רשימת המשתמשים - שולח את הרשימה
            elif text == "GET_NAMES":
                handle_get_names(conn)

            # אם זאת בקשה לשלוח הודעה פרטית
            elif text.startswith("MSG "):
                # בודק תקינות
                parts = text.split(" ", 2)
                if len(parts) < 3:
                    encrypted_send(conn, "ERROR: Invalid MSG format.")
                    continue
                handle_msg(conn, parts)

            # אם זאת בקשה לשלוח הודעת broadcast - שולח הודעה לכולם
            elif text.startswith("BROADCAST "):
                handle_broadcast(conn, text)

            # אם זאת בקשה לחסום - מוסיף לרשימת החסומים
            elif text.startswith("BLOCK "):
                handle_block(conn, text)

            # אם זאת בקשה להסים חסימה - מסיר מרשימת החסומים
            elif text.startswith("UNBLOCK "):
                handle_unblock(conn, text)

            # אם זאת בקשת "נראה לאחרונה"
            elif text.startswith("LAST "):
                handle_last(conn, text)

            # אם זאת בקשה לרשימת האימוג'ים - מחזיר את הרשימה
            elif text.startswith("EMOJI"):
                handle_emoji(conn)

            # אם זאת בקשה לעזרה - שולח את העזרה
            elif text == "HELP":
                encrypted_send(conn, help_text)

            # אם זאת בקשה לסגירת החיבור - יוצא מהלולאה
            elif text == "EXIT":
                break

            # אחרת (בקשה לא תקנית) - שולח הודעת שגיאה
            else:
                encrypted_send(conn, "ERROR: Unknown command. Type HELP.")

    except Exception as e:
        print(f"[ERROR] Connection from {addr} failed: {e}")

    finally:
        # סגירת חיבור תקינה - מחיקת המשתמש וסגירת הסוקט
        with lock:
            if conn in clients:
                name = clients[conn]['name']
                if name in names:
                    del names[name]
                del clients[conn]
        conn.close()

if __name__ == '__main__':
    print(f"[SERVER] Starting on {HOST}:{PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        # s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # אופציונלי
        s.bind((HOST, PORT))
        s.listen()
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()

