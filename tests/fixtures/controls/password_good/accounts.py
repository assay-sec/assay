from argon2 import PasswordHasher

ph = PasswordHasher()


def create_user(db, email, password):
    password_hash = ph.hash(password)
    db.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, password_hash))
