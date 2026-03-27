"""
Database module using SQLite.
Manages users (with their public keys and salted password hashes)
and file metadata (encrypted AES keys, nonces, signatures, hashes).
"""

import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "secure_transfer.db")


def get_db():
    """Open a database connection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the database schema."""
    conn = get_db()
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            public_key TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            original_filename TEXT NOT NULL,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            encrypted_aes_key BLOB NOT NULL,
            nonce BLOB NOT NULL,
            file_hash TEXT NOT NULL,
            signature BLOB NOT NULL,
            uploaded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (sender_id) REFERENCES users(id),
            FOREIGN KEY (recipient_id) REFERENCES users(id)
        );
    """)
    conn.commit()
    conn.close()


def create_user(username: str, password_hash: str, public_key_pem: str) -> int:
    """Insert a new user and return their ID."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (username, password_hash, public_key) VALUES (?, ?, ?)",
        (username, password_hash, public_key_pem),
    )
    conn.commit()
    user_id = cur.lastrowid
    conn.close()
    return user_id


def get_user_by_username(username: str):
    """Look up a user by username."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cur.fetchone()
    conn.close()
    return user


def get_user_by_id(user_id: int):
    """Look up a user by ID."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    user = cur.fetchone()
    conn.close()
    return user


def get_all_users():
    """Return all users."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username FROM users")
    users = cur.fetchall()
    conn.close()
    return users


def save_file_metadata(
    filename: str,
    original_filename: str,
    sender_id: int,
    recipient_id: int,
    encrypted_aes_key: bytes,
    nonce: bytes,
    file_hash: str,
    signature: bytes,
) -> int:
    """Save metadata for an encrypted file transfer."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """INSERT INTO files
           (filename, original_filename, sender_id, recipient_id,
            encrypted_aes_key, nonce, file_hash, signature)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            filename,
            original_filename,
            sender_id,
            recipient_id,
            encrypted_aes_key,
            nonce,
            file_hash,
            signature,
        ),
    )
    conn.commit()
    file_id = cur.lastrowid
    conn.close()
    return file_id


def get_files_for_user(user_id: int):
    """Get all files where the user is the recipient."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """SELECT f.*, u.username as sender_name
           FROM files f
           JOIN users u ON f.sender_id = u.id
           WHERE f.recipient_id = ?
           ORDER BY f.uploaded_at DESC""",
        (user_id,),
    )
    files = cur.fetchall()
    conn.close()
    return files


def get_sent_files(user_id: int):
    """Get all files sent by a user."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """SELECT f.*, u.username as recipient_name
           FROM files f
           JOIN users u ON f.recipient_id = u.id
           WHERE f.sender_id = ?
           ORDER BY f.uploaded_at DESC""",
        (user_id,),
    )
    files = cur.fetchall()
    conn.close()
    return files


def get_file_by_id(file_id: int):
    """Get a single file record by ID."""
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM files WHERE id = ?", (file_id,))
    file_rec = cur.fetchone()
    conn.close()
    return file_rec
