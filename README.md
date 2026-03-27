# 🔐 SecureTransfer – Hybrid Cryptography File Transfer

A secure file transfer web application built with **Python Flask** and **hybrid cryptography**. Files are encrypted with AES-256-GCM, keys are transported using RSA-2048 OAEP, and digital signatures (RSA-PSS) with SHA-256 ensure authenticity and integrity.

---

## Features

- **Symmetric File Encryption** — AES-256-GCM (authenticated encryption)
- **Secure Key Transport** — RSA-2048 OAEP wraps the AES key for the recipient
- **Digital Signatures** — RSA-PSS signs the SHA-256 file hash
- **Integrity Verification** — SHA-256 hash verified on download
- **User Authentication** — Registration/login with salted password hashes (Werkzeug)
- **Live Security Logs** — Animated step-by-step cryptography log in the UI
- **Modern Dark UI** — Drag-and-drop upload, responsive design

---

## Security Architecture

```
UPLOAD (Sender)                        DOWNLOAD (Recipient)
────────────────────────────────────   ──────────────────────────────────────
1. SHA-256(file)  →  file_hash         1. RSA_DECRYPT(enc_aes_key, priv_key)
2. RSA_SIGN(hash, sender_priv_key)     2. AES_GCM_DECRYPT(ciphertext, aes_key)
3. AES_KEY = random 256-bit            3. SHA-256(plaintext) == stored hash?
4. AES_GCM_ENCRYPT(file, AES_KEY)      4. RSA_VERIFY(hash, signature, sender_pub)
5. RSA_ENCRYPT(AES_KEY, recip_pub)     5. ✅ Serve decrypted file
6. Store: ciphertext + enc_key +
          nonce + hash + signature
```

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.10+, Flask 3.0 |
| Cryptography | `cryptography` library (pyca) |
| Database | SQLite (via `sqlite3`) |
| Frontend | HTML5, Vanilla JS, Custom CSS |
| Password Hashing | Werkzeug PBKDF2 |

---

## Project Structure

```
file-transfer-application/
├── app.py                  # Flask application and routes
├── database.py             # SQLite helpers (users, file metadata)
├── requirements.txt        # Python dependencies
├── utils/
│   ├── crypto_aes.py       # AES-256-GCM encrypt / decrypt
│   ├── crypto_rsa.py       # RSA keygen, OAEP, PSS sign/verify
│   └── crypto_hash.py      # SHA-256 digest helpers
├── templates/
│   ├── layout.html         # Base template (navbar, flash messages)
│   ├── login.html          # Register / Login
│   └── dashboard.html      # File upload, download, security logs
├── static/
│   ├── css/style.css       # Dark-mode UI styles
│   └── js/main.js          # Drag-drop, AJAX upload, animated logs
└── uploads/                # Encrypted files (auto-created, git-ignored)
```

---

## Getting Started

### Prerequisites
- Python 3.10 or higher
- pip

### 1. Clone the repository
```bash
git clone https://github.com/<your-username>/file-transfer-application.git
cd file-transfer-application
```

### 2. Create a virtual environment & install dependencies
```powershell
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

```bash
# macOS / Linux
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Run the application
```bash
python app.py
```

Open your browser at **http://127.0.0.1:5000**

---

## Usage

1. **Register** — Create an account. An RSA-2048 key pair is auto-generated. Your **private key** is stored in the session. On re-login, paste it into the dashboard's key panel.
2. **Upload** — Select a recipient, choose a file, and click **Encrypt & Send**. Watch the live security log show: Hash → Sign → AES Encrypt → RSA Key Wrap.
3. **Verify** — On the recipient's dashboard, click **Verify & Info** to see the decryption and signature verification log.
4. **Download** — Click **Download** to get the decrypted, verified file.

> **Note:** After logging out and back in, retrieve your private key from browser DevTools → Application → Session Storage → `private_key_pem` (or save it on registration).

---

## Dependencies

```
Flask==3.0.0
cryptography==42.0.5
Werkzeug==3.0.1
```

---

## Security Notes

> This project is built for **educational purposes** (SEC coursework).
- Private keys are stored in the Flask session (server-side) for demo convenience. In production, the private key would be delivered to the user and never stored on the server.
- SQLite is used in place of a production database.
- The `uploads/` directory stores ciphertext only — plaintext is never persisted to disk.

---

## License

MIT License – Free to use for academic and educational purposes.
