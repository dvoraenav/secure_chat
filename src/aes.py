# AES 128 CBC

# מטריצת החלפת הבתים
s_box = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

# מטריצת החלפת בתים ההפוכה
inv_s_box = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)

# ערכים קבועים לשימוש בהרחבת מפתח
r_con = (
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D, 0x9A
)

# מטריצת MixColumns הקבועה
mix_matrix = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2]
]

# מטריצת MixColumns ההפוכה
inv_mix_matrix = [
    [14, 11, 13, 9],
    [9, 14, 11, 13],
    [13, 9, 14, 11],
    [11, 13, 9, 14]
]

# --- פונקציות עזר ---

# ממיר 16 בתים לרשימה של שורות (מטריצה) בגודל 4x4
def bytes_to_matrix(data):
    matrix = []
    for i in range(0, 16, 4):
        row = [data[i], data[i+1], data[i+2], data[i+3]]
        matrix.append(row)
    return matrix

# ממיר מטריצה בגודל 4x4 בחזרה לרצף בתים (bytes)
def matrix_to_bytes(matrix):
    flat = []
    for row in matrix:
        flat.extend(row) # מוסיף רשימה במקום איבר איבר
    return bytes(flat)

# מבצע xor על כל זוג בתים בין 2 בלוקים
def xor_bytes(a, b):
    result = []
    for x, y in zip(a, b): # עבור 2 רשימות zip מחברת בין זוגות במיקומים זהים
        result.append(x ^ y)
    return bytes(result)

# מוסיף ריפוד (השלמת הבלוק האחרון לגודל 128 bytes)
# הריפוד הוא בתים המכילים את הערך של מספר הבתים החסר
def pad(data):
    padding_len = 16 - (len(data) % 16)
    return data + bytes([padding_len] * padding_len)

# מסיר ריפוד ובודק שהוא תקין
def unpad(data):
    padding_len = data[-1]
    if data[-padding_len:] != bytes([padding_len] * padding_len):
        raise ValueError("Invalid padding")
    return data[:-padding_len]

# כפל בשדה GF(2^8)
# פונקציה מתמטית, מומשה ע"פ הסברים
def gmul(a, b):
    result = 0
    # מבצע 8 סיבובים
    for i in range(8):
        if b & 1:
            result ^= a # אם b אי זוגי - עושים xor בין a לתוצאה
        high_bit = a & 0x80 # בדיקה האם הביט הכי גבוה דלוק (גלישה)
        a = (a << 1) & 0xFF # מכפיל ב-2 ושומר את 8 הביטים הנמוכים
        if high_bit: # במקרה של גלישה
            a ^= 0x1B # מחזיר את a לתחום GF(8^2)
        b >>= 1 # מחלק את b ב-2
    return result

# --- שלבי AES ---

# מחליף את הבתים לפי s_box
def sub_bytes(state):
    for i in range(4):
        for j in range(4):
            state[i][j] = s_box[state[i][j]]

# הפעולה ההפוכה - מחזיר את הבתים לפי inv_s_box
def inv_sub_bytes(state):
    for i in range(4):
        for j in range(4):
            state[i][j] = inv_s_box[state[i][j]]

# מזיז את השורות
def shift_rows(state):
    state[1] = state[1][1:] + state[1][:1]
    state[2] = state[2][2:] + state[2][:2]
    state[3] = state[3][3:] + state[3][:3]

# הפעולה ההפוכה - מחזיר את השורות
def inv_shift_rows(state):
    state[1] = state[1][-1:] + state[1][:-1]
    state[2] = state[2][-2:] + state[2][:-2]
    state[3] = state[3][-3:] + state[3][:-3]

# מערבב עמודות באמצעות כפל gmul
def mix_columns_explicit(state):
    # עבור כל עמודה
    for c in range(4):
        column = [] # העמודה הנוכחית
        for row in range(4):
            column.append(state[row][c])
        new_col = [0, 0, 0, 0]
        # כופל את העמודה בעמודה מהמטריצה mix_matrix ועושה xor
        for row in range(4):
            new_col[row] = (
                gmul(mix_matrix[row][0], column[0]) ^
                gmul(mix_matrix[row][1], column[1]) ^
                gmul(mix_matrix[row][2], column[2]) ^
                gmul(mix_matrix[row][3], column[3])
            )
        # מכניס את העמודה המעורבבת לבלוק
        for row in range(4):
            state[row][c] = new_col[row]

# הפעולה ההפוכה - מחזיר את העמודות
def inv_mix_columns_explicit(state):
    for c in range(4):
        column = [state[row][c] for row in range(4)]
        new_col = [0, 0, 0, 0]
        for row in range(4):
            new_col[row] = (
                gmul(inv_mix_matrix[row][0], column[0]) ^
                gmul(inv_mix_matrix[row][1], column[1]) ^
                gmul(inv_mix_matrix[row][2], column[2]) ^
                gmul(inv_mix_matrix[row][3], column[3])
            )
        for row in range(4):
            state[row][c] = new_col[row]

# עושה xor בין המפתח הנוכחי לבלוק
def add_round_key(state, round_key):
    for i in range(4):
        for j in range(4):
            state[i][j] ^= round_key[i][j]

# הרחבת מפתח - מוציא מהמפתח המקורי 11 מפתחות שונים לכל סיבוב
def expand_key(key):
    key_columns = bytes_to_matrix(key)
    i = 1
    # מבצע 11 סיבובים על 4 העמודות
    while len(key_columns) < 44:
        word = list(key_columns[-1])
        if len(key_columns) % 4 == 0: # עבור כל מילה רביעית
            word = word[1:] + word[:1] # הזזת בתים בסיבוב
            word = [s_box[b] for b in word] # החלפת בתים עם s_box
            word[0] ^= r_con[i] # עושים xor עם ערך מ-r_con כדי שלא יהיה קשר בין המפתחות
            i += 1
        result = []
        for a, b in zip(word, key_columns[-4]):
            result.append(a ^ b) # מבצע xor עם מילה מלפני 4 מילים
        key_columns.append(result) # רשימת העמודות
    matrices = []
    for i in range(11): # מחלקים ל-11 מטריצות של 4x4
        matrices.append(key_columns[4 * i: 4 * (i + 1)])
    return matrices

# --- המחלקה הראשית ---

class AES:
    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("AES 128 דורש מפתח של 16 בתים בדיוק")
        self.round_keys = expand_key(key) # מבצע הרחבת מפתח

    # הצפנת בלוק בודד
    def encrypt_block(self, block):
        state = bytes_to_matrix(block) # הופך את הבלוק למטריצה
        add_round_key(state, self.round_keys[0]) # המפתח של הסיבוב הראשון
        for round in range(1, 10):
            sub_bytes(state) # החלפת בתים
            shift_rows(state) # הזזת שורות
            mix_columns_explicit(state) # ערבוב עמודות
            add_round_key(state, self.round_keys[round]) # המפתח של הסיבוב הבא
        # סיבוב אחרון ללא ערבוב עמודות
        sub_bytes(state) # החלפת בתים
        shift_rows(state) # הזזת שורות
        add_round_key(state, self.round_keys[10]) # המפתח של הסיבוב האחרון
        return matrix_to_bytes(state) # מחזיר כרצף bytes

    # פענוח בלוק בודד
    def decrypt_block(self, block):
        state = bytes_to_matrix(block)
        # מתחיל מהסוף
        add_round_key(state, self.round_keys[10])
        inv_shift_rows(state)
        inv_sub_bytes(state)
        for round in range(9, 0, -1):
            add_round_key(state, self.round_keys[round])
            inv_mix_columns_explicit(state)
            inv_shift_rows(state)
            inv_sub_bytes(state)
        add_round_key(state, self.round_keys[0])
        return matrix_to_bytes(state)

    # הצפנת טקסט בשיטת CBC
    def encrypt_cbc(self, plaintext, iv):
        plaintext = pad(plaintext) # מוסיף ריפוד
        ciphertext = b''
        previous = iv
        # עבור כל בלוק
        for i in range(0, len(plaintext), 16):
            # עושה xor עם הבלוק הקודם (או ה-iv בבלוק הראשון)
            block = xor_bytes(plaintext[i:i+16], previous)
            # מצפין את הבלוק
            encrypted = self.encrypt_block(block)
            ciphertext += encrypted
            previous = encrypted
        return ciphertext

    # פענוח טקסט בשיטת CBC
    def decrypt_cbc(self, ciphertext, iv):
        plaintext = b''
        previous = iv
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i+16]
            # מפענח את הבלוק
            decrypted = self.decrypt_block(block)
            plaintext += xor_bytes(decrypted, previous)
            previous = block
        return unpad(plaintext) # מסיר ריפוד