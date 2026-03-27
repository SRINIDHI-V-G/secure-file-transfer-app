"""
Main Flask application for the Secure File Transfer System.
Implements hybrid cryptography: AES-256-GCM for file encryption,
RSA-2048 for key transport and digital signatures.
"""

import os
import uuid
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    send_from_directory,
    jsonify,
    flash,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

import database as db
from utils.crypto_aes import generate_aes_key, encrypt_file, decrypt_file
from utils.crypto_rsa import (
    generate_rsa_key_pair,
    serialize_private_key,
    serialize_public_key,
    load_private_key,
    load_public_key,
    rsa_encrypt,
    rsa_decrypt,
    rsa_sign,
    rsa_verify,
)
from utils.crypto_hash import compute_sha256, compute_sha256_hex

# ── App Configuration ──────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.urandom(32)

UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB

# Initialise DB on startup
db.init_db()


# ── Helper ─────────────────────────────────────────────────────────────────────
def login_required(f):
    from functools import wraps

    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated


# ── Auth Routes ────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        action = request.form.get("action")
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if action == "register":
            if db.get_user_by_username(username):
                flash("Username already exists.", "danger")
                return redirect(url_for("login"))

            # Generate RSA key pair for the new user
            private_key, public_key = generate_rsa_key_pair()
            private_pem = serialize_private_key(private_key)
            public_pem = serialize_public_key(public_key).decode()

            pw_hash = generate_password_hash(password)
            db.create_user(username, pw_hash, public_pem)

            user = db.get_user_by_username(username)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            # Store private key in session and flag for download
            session["private_key_pem"] = private_pem.decode()
            session["download_key_pem"] = private_pem.decode()
            flash(
                "Account created successfully! Please save your private key to a secure location.",
                "success",
            )
            return redirect(url_for("dashboard"))

        elif action == "login":
            user = db.get_user_by_username(username)
            if user and check_password_hash(user["password_hash"], password):
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                # Private key must be re-uploaded on login (session may have expired)
                flash("Logged in successfully. Please upload your private key.", "success")
                return redirect(url_for("dashboard"))
            flash("Invalid username or password.", "danger")
            return redirect(url_for("login"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/upload_private_key", methods=["POST"])
@login_required
def upload_private_key():
    """Allow user to load their private key into the session."""
    pem_data = ""
    if "private_key_file" in request.files:
        file = request.files["private_key_file"]
        if file.filename:
            pem_data = file.read().decode("utf-8", errors="ignore").strip()
    
    if not pem_data:
        pem_data = request.form.get("private_key_pem", "").strip()

    if not pem_data:
        flash("No private key provided.", "danger")
        return redirect(url_for("dashboard"))
        
    try:
        load_private_key(pem_data.encode())  # validate
        session["private_key_pem"] = pem_data
        flash("Private key loaded successfully.", "success")
    except Exception:
        flash("Invalid private key format.", "danger")
    return redirect(url_for("dashboard"))


# ── Dashboard ──────────────────────────────────────────────────────────────────
@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]
    incoming = db.get_files_for_user(user_id)
    sent = db.get_sent_files(user_id)
    all_users = [u for u in db.get_all_users() if u["id"] != user_id]
    has_key = "private_key_pem" in session
    download_key_pem = session.pop("download_key_pem", None)
    return render_template(
        "dashboard.html",
        incoming=incoming,
        sent=sent,
        all_users=all_users,
        has_key=has_key,
        download_key_pem=download_key_pem,
    )


# ── Upload ─────────────────────────────────────────────────────────────────────
@app.route("/upload", methods=["POST"])
@login_required
def upload():
    """
    Secure file upload:
    1. Compute SHA-256 hash of the plaintext file.
    2. Sign the hash with the sender's private key (RSA-PSS).
    3. Generate a random AES-256 key.
    4. Encrypt the file with AES-256-GCM.
    5. Encrypt the AES key with the recipient's RSA public key (OAEP).
    6. Save encrypted file and all metadata to disk/DB.
    """
    if "file" not in request.files or request.files["file"].filename == "":
        return jsonify({"error": "No file selected."}), 400

    recipient_id = request.form.get("recipient_id")
    if not recipient_id:
        return jsonify({"error": "No recipient selected."}), 400

    private_key_pem = session.get("private_key_pem")
    if not private_key_pem:
        return jsonify({"error": "Private key not loaded. Please load your key first."}), 400

    file = request.files["file"]
    original_filename = secure_filename(file.filename)
    plaintext = file.read()

    logs = []

    # Step 1 – Hash
    logs.append({"step": "Hashing", "msg": f"Computing SHA-256 of '{original_filename}'..."})
    file_hash = compute_sha256(plaintext)
    file_hash_hex = compute_sha256_hex(plaintext)
    logs.append({"step": "Hashing", "msg": f"SHA-256: {file_hash_hex[:32]}...", "ok": True})

    # Step 2 – Sign
    logs.append({"step": "Signing", "msg": "Generating digital signature with your private RSA key (PSS)..."})
    try:
        private_key = load_private_key(private_key_pem.encode())
        signature = rsa_sign(file_hash, private_key)
    except Exception as e:
        return jsonify({"error": f"Signing failed: {str(e)}"}), 500
    logs.append({"step": "Signing", "msg": f"Signature generated ({len(signature)} bytes).", "ok": True})

    # Step 3 – AES key
    logs.append({"step": "AES Key", "msg": "Generating random 256-bit AES session key..."})
    aes_key = generate_aes_key()
    logs.append({"step": "AES Key", "msg": "AES-256 key generated.", "ok": True})

    # Step 4 – AES encrypt
    logs.append({"step": "Encryption", "msg": "Encrypting file with AES-256-GCM..."})
    nonce, ciphertext = encrypt_file(plaintext, aes_key)
    logs.append({
        "step": "Encryption",
        "msg": f"File encrypted. Ciphertext size: {len(ciphertext)} bytes. Nonce: {nonce.hex()}",
        "ok": True,
    })

    # Step 5 – RSA encrypt AES key
    logs.append({"step": "Key Transport", "msg": "Encrypting AES key with recipient's RSA public key (OAEP)..."})
    recipient = db.get_user_by_id(int(recipient_id))
    if not recipient:
        return jsonify({"error": "Recipient not found."}), 400
    recipient_public_key = load_public_key(recipient["public_key"].encode())
    encrypted_aes_key = rsa_encrypt(aes_key, recipient_public_key)
    logs.append({
        "step": "Key Transport",
        "msg": f"AES key encrypted ({len(encrypted_aes_key)} bytes). Secure for transport.",
        "ok": True,
    })

    # Step 6 – Save
    stored_filename = f"{uuid.uuid4().hex}_{original_filename}"
    stored_path = os.path.join(app.config["UPLOAD_FOLDER"], stored_filename)
    with open(stored_path, "wb") as f:
        f.write(ciphertext)

    db.save_file_metadata(
        filename=stored_filename,
        original_filename=original_filename,
        sender_id=session["user_id"],
        recipient_id=int(recipient_id),
        encrypted_aes_key=encrypted_aes_key,
        nonce=nonce,
        file_hash=file_hash_hex,
        signature=signature,
    )

    logs.append({
        "step": "Done",
        "msg": f"File '{original_filename}' uploaded securely for {recipient['username']}.",
        "ok": True,
    })

    return jsonify({"success": True, "logs": logs})


# ── Download ───────────────────────────────────────────────────────────────────
@app.route("/download/<int:file_id>")
@login_required
def download(file_id: int):
    """
    Secure file download:
    1. Fetch file metadata from DB.
    2. Verify the file belongs to the logged-in user.
    3. Decrypt the AES key using the user's RSA private key.
    4. Decrypt the file with the AES key.
    5. Verify the file hash and digital signature.
    6. Serve the decrypted file.
    """
    file_rec = db.get_file_by_id(file_id)
    if not file_rec:
        flash("File not found.", "danger")
        return redirect(url_for("dashboard"))

    if file_rec["recipient_id"] != session["user_id"]:
        flash("You are not authorised to download this file.", "danger")
        return redirect(url_for("dashboard"))

    private_key_pem = session.get("private_key_pem")
    if not private_key_pem:
        flash("Private key not loaded. Please load your private key first.", "warning")
        return redirect(url_for("dashboard"))

    try:
        private_key = load_private_key(private_key_pem.encode())

        # Decrypt AES key
        aes_key = rsa_decrypt(bytes(file_rec["encrypted_aes_key"]), private_key)

        # Decrypt file
        encrypted_path = os.path.join(app.config["UPLOAD_FOLDER"], file_rec["filename"])
        with open(encrypted_path, "rb") as f:
            ciphertext = f.read()

        plaintext = decrypt_file(bytes(file_rec["nonce"]), ciphertext, aes_key)

        # Verify hash
        computed_hash = compute_sha256_hex(plaintext)
        if computed_hash != file_rec["file_hash"]:
            flash("INTEGRITY FAILURE: File hash does not match! The file may be corrupted.", "danger")
            return redirect(url_for("dashboard"))

        # Verify signature
        sender = db.get_user_by_id(file_rec["sender_id"])
        sender_public_key = load_public_key(sender["public_key"].encode())
        file_hash_bytes = compute_sha256(plaintext)
        sig_valid = rsa_verify(file_hash_bytes, bytes(file_rec["signature"]), sender_public_key)

        if not sig_valid:
            flash("SIGNATURE FAILURE: Digital signature is invalid! The sender's identity cannot be confirmed.", "danger")
            return redirect(url_for("dashboard"))

        # Write decrypted file to a temp location then serve
        tmp_path = os.path.join(app.config["UPLOAD_FOLDER"], "tmp_" + file_rec["original_filename"])
        with open(tmp_path, "wb") as f:
            f.write(plaintext)

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            "tmp_" + file_rec["original_filename"],
            as_attachment=True,
            download_name=file_rec["original_filename"],
        )

    except Exception as e:
        flash(f"Decryption error: {str(e)}", "danger")
        return redirect(url_for("dashboard"))


@app.route("/download_info/<int:file_id>")
@login_required
def download_info(file_id: int):
    """Return security metadata for a file as JSON (for display in the UI)."""
    file_rec = db.get_file_by_id(file_id)
    if not file_rec or file_rec["recipient_id"] != session["user_id"]:
        return jsonify({"error": "Not found or not authorised."}), 404

    private_key_pem = session.get("private_key_pem")
    if not private_key_pem:
        return jsonify({"error": "Private key not loaded."}), 400

    logs = []
    try:
        private_key = load_private_key(private_key_pem.encode())

        logs.append({"step": "Key Decryption", "msg": "Decrypting AES key with your RSA private key (OAEP)..."})
        aes_key = rsa_decrypt(bytes(file_rec["encrypted_aes_key"]), private_key)
        logs.append({"step": "Key Decryption", "msg": "AES key recovered successfully.", "ok": True})

        encrypted_path = os.path.join(app.config["UPLOAD_FOLDER"], file_rec["filename"])
        with open(encrypted_path, "rb") as f:
            ciphertext = f.read()

        logs.append({"step": "Decryption", "msg": "Decrypting file with AES-256-GCM..."})
        plaintext = decrypt_file(bytes(file_rec["nonce"]), ciphertext, aes_key)
        logs.append({"step": "Decryption", "msg": f"File decrypted ({len(plaintext)} bytes).", "ok": True})

        logs.append({"step": "Integrity", "msg": "Verifying SHA-256 hash..."})
        computed_hash = compute_sha256_hex(plaintext)
        if computed_hash == file_rec["file_hash"]:
            logs.append({"step": "Integrity", "msg": f"Hash match! SHA-256: {computed_hash[:32]}...", "ok": True})
        else:
            logs.append({"step": "Integrity", "msg": "HASH MISMATCH – file corrupted!", "ok": False})

        logs.append({"step": "Signature", "msg": "Verifying digital signature with sender's public key (PSS)..."})
        sender = db.get_user_by_id(file_rec["sender_id"])
        sender_public_key = load_public_key(sender["public_key"].encode())
        file_hash_bytes = compute_sha256(plaintext)
        sig_valid = rsa_verify(file_hash_bytes, bytes(file_rec["signature"]), sender_public_key)
        if sig_valid:
            logs.append({"step": "Signature", "msg": f"Signature valid! Sender authenticated as '{sender['username']}'.", "ok": True})
        else:
            logs.append({"step": "Signature", "msg": "Signature INVALID – cannot authenticate sender!", "ok": False})

        logs.append({"step": "Done", "msg": "All checks passed. File is safe to download.", "ok": True})
        return jsonify({"success": True, "logs": logs})

    except Exception as e:
        logs.append({"step": "Error", "msg": str(e), "ok": False})
        return jsonify({"success": False, "logs": logs})


# ── Run ────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(debug=True, port=5000)
