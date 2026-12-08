import re
import string
import secrets
import sqlite3
import hashlib

DB_FILE = "passwords.db"

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "111111", "123123", "admin", "letmein", "welcome", "iloveyou",
    "monkey", "dragon", "football", "password1", "qwerty123", "000000",
}


# ---------------- Strength checks ----------------

def check_length(pwd):
    if len(pwd) >= 12:
        return 2, []
    elif len(pwd) >= 8:
        return 1, ["Use at least 12 characters for better security."]
    else:
        return 0, ["Password is too short. Use at least 8 characters."]


def check_complexity(pwd):
    score = 0
    feedback = []

    if re.search(r'[A-Z]', pwd):
        score += 1
    else:
        feedback.append("Add at least one uppercase letter.")

    if re.search(r'[a-z]', pwd):
        score += 1
    else:
        feedback.append("Add at least one lowercase letter.")

    if re.search(r'\d', pwd):
        score += 1
    else:
        feedback.append("Add at least one digit.")

    # Any non-letter, non-digit character counts as special
    if re.search(r'[^A-Za-z0-9]', pwd):
        score += 1
    else:
        feedback.append("Add at least one special character.")

    return score, feedback


def strength_label(score):
    if score >= 5:
        return "Strong"
    elif score >= 3:
        return "Medium"
    return "Weak"


def analyze(pwd, username=""):
    length_score, length_feedback = check_length(pwd)
    complexity_score, complexity_feedback = check_complexity(pwd)

    total_score = length_score + complexity_score
    feedback = length_feedback + complexity_feedback

    if pwd.lower() in COMMON_PASSWORDS:
        feedback.append("This password is too common. Choose a more unique password.")
        total_score = 0

    if username and username.lower() in pwd.lower():
        feedback.append("Password should not contain your username.")
        total_score = 0

    if is_reused(pwd):
        feedback.append("You have used this password before. Choose a new one.")
        total_score = 0

    return total_score, feedback


# ---------------- Password generator ----------------

def generate_password(length=12):
    if length < 8:
        raise ValueError("Password length should be at least 8 characters.")

    # Guarantee one of each category, then fill the rest randomly
    pools = [string.ascii_uppercase, string.ascii_lowercase,
             string.digits, string.punctuation]
    chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    chars += [secrets.choice(all_chars) for _ in range(length - len(chars))]

    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ---------------- Database ----------------

def init_db():
    con = sqlite3.connect(DB_FILE)          # creates passwords.db if it doesn't exist
    cur = con.cursor()
    cur.execute('''CREATE TABLE IF NOT EXISTS passwords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    salt TEXT NOT NULL,
                    hash TEXT NOT NULL
                )''')
    con.commit()
    con.close()


def hash_password(password, salt):
    # PBKDF2 with a random salt is much safer than plain SHA-256
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()


def save_password(password):
    salt = secrets.token_bytes(16)
    hashed = hash_password(password, salt)
    con = sqlite3.connect(DB_FILE)
    cur = con.cursor()
    cur.execute("INSERT INTO passwords (salt, hash) VALUES (?, ?)", (salt.hex(), hashed))
    con.commit()
    con.close()


def is_reused(password):
    con = sqlite3.connect(DB_FILE)
    cur = con.cursor()
    cur.execute("SELECT salt, hash FROM passwords")
    rows = cur.fetchall()
    con.close()

    for salt_hex, stored_hash in rows:
        if hash_password(password, bytes.fromhex(salt_hex)) == stored_hash:
            return True
    return False


def show_saved():
    con = sqlite3.connect(DB_FILE)
    cur = con.cursor()
    cur.execute("SELECT id, hash FROM passwords")
    rows = cur.fetchall()
    con.close()

    if not rows:
        print("No passwords saved yet.")
        return
    print(f"\n{len(rows)} saved password(s) (stored as hashes, originals can't be recovered):")
    for pid, h in rows:
        print(f"ID {pid} | hash: {h[:20]}...")


# ---------------- Menu ----------------

def main():
    init_db()
    while True:
        print("\nPassword Analyzer")
        print("1. Analyze Password")
        print("2. Generate Password")
        print("3. Check if a password was used before")
        print("4. View saved passwords")
        print("5. Exit")
        choice = input("Enter your choice: ").strip()

        if choice == '1':
            pwd = input("Enter the password to analyze: ")
            username = input("Enter your username (optional): ").strip()
            score, feedback = analyze(pwd, username)
            print(f"Password Score: {score}/6 ({strength_label(score)})")
            for f in feedback:
                print(f"- {f}")

            if score >= 5:
                if input("Save this as your password? (y/n): ").strip().lower() == 'y':
                    save_password(pwd)
                    print("Saved.")
            else:
                print(f"Suggestion: {generate_password(14)}")

        elif choice == '2':
            try:
                length = int(input("Enter desired password length (minimum 8): "))
                new_password = generate_password(length)
                print(f"Generated Password: {new_password}")
                if input("Save this password? (y/n): ").strip().lower() == 'y':
                    save_password(new_password)
                    print("Saved.")
            except ValueError as e:
                print(f"Invalid input: {e}")

        elif choice == '3':
            pwd = input("Enter the password to check: ")
            if is_reused(pwd):
                print("Yes, this password is already saved in the database.")
            else:
                print("No, this password has not been used before.")

        elif choice == '4':
            show_saved()

        elif choice == '5':
            print("Exiting...")
            break
        else:
            print("Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
