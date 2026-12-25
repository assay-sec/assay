import hashlib


def create_user(db, email, password):
    stored = hashlib.sha256(password.encode()).hexdigest()
    db.execute("INSERT INTO users (email, password) VALUES (?, ?)", (email, stored))
