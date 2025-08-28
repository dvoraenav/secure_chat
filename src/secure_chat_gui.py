# קוד לקוח
# כולל 2 מסכים:
# מסך התחברות: מאפשר התחברות עם שם משתמש, בודק שלא קיים כבר שם כזה ופותח מסך צ'אט
# מסך צ'אט: מקים חיבור מוצפן עם AES 128 CBC, DH, RSA, nonce המאפשר ללקוח:
# 1. שליחת הודעות פרטיות והודעות broadcast
# 2. בדיקת "נראה לאחרונה" על משתמש אחר
# 3. חסימת משתמש אחר
# 4. קבלת מידע נוסף (עזרה ואימוג'ים)
#

import sys
import threading
import secrets
from PyQt6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QLabel, QLineEdit, QPushButton,
    QMessageBox, QListWidget, QTextEdit, QHBoxLayout,QDialog, QPlainTextEdit
)

from PyQt6.QtCore import Qt, QTimer, QObject, pyqtSignal
from aes import AES
from protocol import generate_dh_keypair, compute_dh_shared_key, generate_rsa_keypair, rsa_sign, send_with_length, \
    recv_with_length, build_message
from hashlib import sha256
import socket
from PyQt6.QtCore import QMetaObject, Q_ARG
SERVER_IP = '127.0.0.1'
SERVER_PORT = 8080

# פותח חיבור מוצפן עם השרת
def connection():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # סוקט TCP
    sock.connect((SERVER_IP, SERVER_PORT))
    # מפתח DH
    priv_dh, pub_dh = generate_dh_keypair()
    sock.sendall(pub_dh.to_bytes(256, 'big'))
    server_pub = int.from_bytes(sock.recv(256), 'big')
    shared_key = compute_dh_shared_key(server_pub, priv_dh)
    # AES 128 מהמפתח
    aes_key = shared_key.to_bytes(32, 'big')[:16]
    aes = AES(aes_key)
    # RSA
    private_key, public_key = generate_rsa_keypair()
    e_bytes = public_key[0].to_bytes((public_key[0].bit_length() + 7) // 8, 'big')
    n_bytes = public_key[1].to_bytes((public_key[1].bit_length() + 7) // 8, 'big')
    send_with_length(sock, e_bytes)
    send_with_length(sock, n_bytes)
    return sock, aes, private_key

# מסך ההתחברות
class LoginWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure Chat - Login")
        self.setGeometry(100, 100, 300, 150)
        self.setup_ui()

    # מרכיב את הממשק הגרפי של החלון
    def setup_ui(self):
        layout = QVBoxLayout()
        # הזנת שם משתמש
        self.label = QLabel("Enter your username:")
        layout.addWidget(self.label)
        self.username_input = QLineEdit()
        layout.addWidget(self.username_input)
        # כפתור התחברות
        self.login_button = QPushButton("Login")
        self.login_button.clicked.connect(self.login)
        layout.addWidget(self.login_button)
        self.setLayout(layout)

    # מתחבר לשרת עם שם משתמש
    def login(self):
        username = self.username_input.text().strip()
        if not username:
            QMessageBox.warning(self, "Error", "Please enter a username.")
            return

        try:
            # התחברות זמנית רק כדי לבדוק שם משתמש
            sock, aes, private_key = connection()

            # שליחת פקודת NAME
            plaintext = f"NAME {username}"
            nonce = secrets.token_hex(8)
            iv = secrets.token_bytes(16)
            encrypted_message = build_message(nonce, plaintext, iv, aes, private_key)
            send_with_length(sock, iv)
            send_with_length(sock, encrypted_message)

            # קבלה וניתוח תשובת השרת
            iv = recv_with_length(sock)
            ciphertext = recv_with_length(sock)
            response = aes.decrypt_cbc(ciphertext, iv).decode()

            if "ERROR: Name already taken." in response: # מקפיץ מסג' בוקס שגיאה אם כבר קיים כזה משתמש
                QMessageBox.warning(self, "Username Error", "This username is already taken. Please choose another.")
                sock.close()
                return
            sock.close()

        except Exception as e:
            QMessageBox.critical(self, "Connection Error", str(e))
            return

        self.hide() # מסתיר את חלון ההתחברות
        self.chat_window = ChatWindow(username) # יוצר חלון צ'אט עבור שם המשתמש
        self.chat_window.show() # מציג את חלון הצ'אט

# מחלקת עזר להקפצת מסג' בוקס - עזרה ואימוג'י
class SignalWrapper(QObject):
    show_msg_signal = pyqtSignal(str, str)

# מסך הצ'אט
class ChatWindow(QWidget):
    def __init__(self, username):
        super().__init__()
        self.username = username
        self.sock = None
        self.aes = None
        self.private_key = None
        self.setWindowTitle(f"Secure Chat - {username}")
        self.setGeometry(150, 150, 800, 500)
        self.setup_ui()
        self.connect_to_server()
        self.blocked_users = set()
        # עבור הקפצת מסג' בוקס - עזרה ואימוג'י
        self.signals = SignalWrapper()
        self.signals.show_msg_signal.connect(self.show_message_box)

    # עבור הקפצת מסג' בוקס - עזרה ואימוג'י
    def show_message_box(self, title, text):
        QMessageBox.information(self, title, text)

    # מרכיב את הממשק הגרפי של החלון
    def setup_ui(self):
        main_layout = QHBoxLayout()

        # רשימת המשתמשים
        self.user_list = QListWidget()
        self.user_list.clicked.connect(self.select_user)

        # הצגת ההודעות
        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)

        # שליחת הודעות פרטיות
        self.message_input = QLineEdit()
        self.send_button = QPushButton("Send")
        self.send_button.clicked.connect(self.send_message)

        # הקפצת מסג' בוקס למידע על אימוג'ים
        self.emoji_button = QPushButton("😊 Emoji")
        self.emoji_button.clicked.connect(self.send_emoji_command)

        # שליחת הודעת broadcast
        self.broadcast_button = QPushButton("📢 Broadcast")
        self.broadcast_button.clicked.connect(self.send_broadcast)

        # הצגת "נראה לאחרונה"
        self.last_button = QPushButton("🕒 Last")
        self.last_button.clicked.connect(self.send_last_seen)

        # הקפצת מסג' בוקס למידע על פעולות
        self.help_button = QPushButton("❓ Help")
        self.help_button.clicked.connect(self.send_help)

        # חסימת משתמש
        self.block_button = QPushButton("🚫 Block")
        self.block_button.setEnabled(False)  # רק כשנבחר משתמש
        self.block_button.clicked.connect(self.toggle_block)

        # מראה סמן יד בעת ריחוף על הכפתורים
        self.emoji_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.broadcast_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.last_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.help_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.block_button.setCursor(Qt.CursorShape.PointingHandCursor)

        # מגדיר שם מזהה פנימי לכפתור
        self.emoji_button.setObjectName("emoji_button")
        self.broadcast_button.setObjectName("broadcast_button")
        self.last_button.setObjectName("last_button")
        self.help_button.setObjectName("help_button")
        self.block_button.setObjectName("block_button")

        # מגדיר פריסה אופקית לכפתורים הקטנים
        button_layout = QHBoxLayout()
        button_layout.addWidget(self.emoji_button)
        button_layout.addWidget(self.broadcast_button)
        button_layout.addWidget(self.last_button)
        button_layout.addWidget(self.help_button)
        button_layout.addWidget(self.block_button)

        # מגדיר פריסה אנכית לעמודה ימנית
        right_layout = QVBoxLayout()
        right_layout.addWidget(self.chat_display)
        right_layout.addWidget(self.message_input)
        right_layout.addWidget(self.send_button)
        right_layout.addLayout(button_layout)

        # בעמודה השמאלית תופיע רק רשימת המשתמשים
        main_layout.addWidget(self.user_list)
        main_layout.addLayout(right_layout)
        self.setLayout(main_layout)
        self.selected_user = None # כרגע לא נבחר משתמש

    # חוסם ומסיר חסימות משתמשים
    def toggle_block(self):
        if not self.selected_user:
            return

        # מסיר חסימה על המשתמש הנבחר ומשנה את הכפתור בחזרה ל"חסום"
        if self.selected_user in self.blocked_users:
            self.blocked_users.remove(self.selected_user)
            self.send_command(f"UNBLOCK {self.selected_user}")
            self.block_button.setText("🚫 Block")
            self.chat_display.append(f"[You unblocked {self.selected_user}]")
        # חוסם את המשתמש הנבחר ומשנה את הכפתור ל"הסר חסימה"
        else:
            self.blocked_users.add(self.selected_user)
            self.send_command(f"BLOCK {self.selected_user}")
            self.block_button.setText("✅ Unblock")
            self.chat_display.append(f"[You blocked {self.selected_user}]")

    # מבקש מהשרת את רשימת האימוג'ים
    def send_emoji_command(self):
        self.send_command("EMOJI")

    # שולח הודעת ברודקאסט לכל המשתמשים
    def send_broadcast(self):
        text = self.message_input.text().strip()
        if not text:
            return
        self.send_command(f"BROADCAST {text}")
        self.chat_display.append(f"[Broadcast]: {text}")
        self.message_input.clear()

    # מבקש מהשרת את זמן ההופעה האחרון של המשתמש הנבחר
    def send_last_seen(self):
        if not self.selected_user:
            QMessageBox.warning(self, "Select User", "Please select a user to check.")
            return
        self.send_command(f"LAST {self.selected_user}")

    # מבקש מהשרת הודעת עזרה
    def send_help(self):
        self.send_command("HELP")

    # יוצר חיבור מוצפן
    def connect_to_server(self):
        try:
            # פותח חיבור עם השרת
            self.sock, self.aes, self.private_key = connection()

            # שולח פקודת NAME
            self.send_command(f"NAME {self.username}")

            # מדפיס הודעה על ההצפנה
            self.chat_display.append("""[SYSTEM]: Secure session established:
        - Diffie Hellman key exchange completed
        - AES 128 CBC encryption active
        - RSA digital signature verified
        - Nonce mechanism enabled (anti-replay)""")

            # פותח תהליכון לטיפול במשתמש
            threading.Thread(target=self.listen, daemon=True).start()

            # שולח בקשה לקבל את רשימת הלקוחות הקיימים
            self.send_command("GET_NAMES")

        except Exception as e:
            QMessageBox.critical(self, "Connection Error", str(e))
            self.close()

    # מאזין להודעות נכנסות מהשרת
    def listen(self):
        while True:
            try:
                # פענוח ההודעה
                iv = recv_with_length(self.sock)
                ciphertext = recv_with_length(self.sock)
                plaintext = self.aes.decrypt_cbc(ciphertext, iv).decode()

                # אם היא מכילה את רשימת המשתמשים
                if plaintext.startswith("Connected users: "):
                    # ממירים את המחרוזת לרשימת שמות
                    names = plaintext.split(": ", 1)[1].split(", ")
                    self.user_list.clear()
                    # מוסיפים את השמות לרשימת המשתמשים בצ'אט (חוץ מעצמי)
                    for name in names:
                        if name != self.username:
                            self.user_list.addItem(name)

                # אם היא מכילה עזרה / אימוג'ים - מקפיצים מסג' בוקס
                elif plaintext.startswith("Available emojis:"):
                    self.signals.show_msg_signal.emit("Emoji List", plaintext)
                elif plaintext.startswith("Available commands:"):
                    self.signals.show_msg_signal.emit("Help", plaintext)

                # אחרת: מדפיסים למסך הצ'אט
                else:
                    self.chat_display.append(f"{plaintext}")

            except Exception as e:
                self.chat_display.append(f"[ERROR] {e}")
                break

    # שולח הודעה אישית למשתמש הנבחר
    def send_message(self):
        # קורא את הטקסט מהתיבה ומנקה רווחים
        text = self.message_input.text().strip()
        if not text or not self.selected_user:
            return
        self.send_command(f"MSG {self.selected_user} {text}")
        self.chat_display.append(f"[To {self.selected_user}]: {text}")
        self.message_input.clear()

    # מעדכן את המשתמש הנבחר
    def select_user(self):
        item = self.user_list.currentItem()
        if item:
            self.selected_user = item.text()
            self.block_button.setEnabled(True)
            if self.selected_user in self.blocked_users:
                self.block_button.setText("✅ Unblock")
            else:
                self.block_button.setText("🚫 Block")

    # שולח פקודה מוצפנת לשרת
    def send_command(self, text):
        nonce = secrets.token_hex(8)  # יוצר 16 תווים ייחודיים
        iv = secrets.token_bytes(16)
        encrypted_message = build_message(nonce, text, iv, self.aes, self.private_key)
        send_with_length(self.sock, iv)
        send_with_length(self.sock, encrypted_message)

    # מגדיר סגנונות עיצוב לממשק הגרפי
    def apply_custom_style(app):
        style = """
            QWidget {
                background-color: #f0f0f5;
                font-family: "Segoe UI";
                font-size: 14px;
            }

            QTextEdit, QListWidget, QLineEdit {
                background-color: white;
                border: 2px solid #ccc;
                border-radius: 5px;
                padding: 6px;
            }

            QPushButton {
                background-color: #4CAF50;
                color: white;
                border-radius: 5px;
                padding: 6px 12px;
            }

            QPushButton:hover {
                background-color: #45a049;
            }

            QPushButton:pressed {
                background-color: #3e8e41;
            }

            QPushButton#emoji_button {
                background-color: #ffcc00;
                color: black;
            }

            QPushButton#broadcast_button {
                background-color: #ff6666;
            }

            QPushButton#last_button {
                background-color: #66ccff;
            }

            QPushButton#help_button {
                background-color: #cc99ff;
            }

            QPushButton#block_button {
                background-color: #ff6666;
            }

            QPushButton#block_button[checked="true"] {
                background-color: #999;
            }
        """
        app.setStyleSheet(style)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    ChatWindow.apply_custom_style(app)
    # פותח את חלון ההתחברות
    login = LoginWindow()
    login.show()
    sys.exit(app.exec())

