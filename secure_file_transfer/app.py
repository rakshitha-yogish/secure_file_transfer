from flask import Flask, render_template, request, redirect, url_for, send_file, flash
from werkzeug.utils import secure_filename
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
import os

app = Flask(__name__)
app.secret_key = 'supersecretkey'

# Directory setup
UPLOAD_FOLDER = 'uploads'
KEY_FOLDER = 'keys'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(KEY_FOLDER, exist_ok=True)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        key = RSA.generate(2048)

        private_key = key.export_key()
        public_key = key.publickey().export_key()

        with open(f"{KEY_FOLDER}/{username}_private.pem", "wb") as f:
            f.write(private_key)

        with open(f"{KEY_FOLDER}/{username}_public.pem", "wb") as f:
            f.write(public_key)

        flash(f"✅ Keys generated for {username}", "success")
        return redirect(url_for('index'))

    return render_template('register.html')

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if request.method == 'POST':
        sender = request.form['sender']
        recipient = request.form['recipient']
        file = request.files['file']

        if not file:
            flash("❌ No file selected", "danger")
            return redirect(url_for('upload'))

        try:
            recipient_key_path = f"{KEY_FOLDER}/{recipient}_public.pem"
            if not os.path.exists(recipient_key_path):
                flash("❌ Recipient public key not found", "danger")
                return redirect(url_for('upload'))

            public_key = RSA.import_key(open(recipient_key_path).read())
            session_key = get_random_bytes(16)

            # Encrypt file with AES
            filename = secure_filename(file.filename)
            data = file.read()
            cipher_aes = AES.new(session_key, AES.MODE_EAX)
            ciphertext, tag = cipher_aes.encrypt_and_digest(data)

            encrypted_file_path = f"{UPLOAD_FOLDER}/{filename}.enc"
            with open(encrypted_file_path, 'wb') as out_file:
                out_file.write(cipher_aes.nonce)
                out_file.write(tag)
                out_file.write(ciphertext)

            # Encrypt AES session key with recipient's RSA public key
            cipher_rsa = PKCS1_OAEP.new(public_key)
            enc_session_key = cipher_rsa.encrypt(session_key)
            with open(f"{UPLOAD_FOLDER}/{filename}.key", 'wb') as key_file:
                key_file.write(enc_session_key)

            flash(f"✅ File '{filename}' encrypted and uploaded", "success")
            return redirect(url_for('index'))

        except Exception as e:
            flash(f"❌ Upload failed: {str(e)}", "danger")
            return redirect(url_for('upload'))

    return render_template('upload.html')

@app.route('/download', methods=['GET', 'POST'])
def download():
    if request.method == 'POST':
        username = request.form['username']
        filename = request.form['filename']

        enc_file_path = f"{UPLOAD_FOLDER}/{filename}"
        enc_key_path = f"{UPLOAD_FOLDER}/{filename.replace('.enc', '.key')}"
        private_key_path = f"{KEY_FOLDER}/{username}_private.pem"

        if not os.path.exists(enc_file_path) or not os.path.exists(enc_key_path):
            flash("❌ Encrypted file or key file not found", "danger")
            return redirect(url_for('download'))

        if not os.path.exists(private_key_path):
            flash("❌ Private key not found for user", "danger")
            return redirect(url_for('download'))

        try:
            # Load RSA private key
            with open(private_key_path, 'rb') as f:
                private_key = RSA.import_key(f.read())

            # Read encrypted AES session key
            with open(enc_key_path, 'rb') as f:
                enc_session_key = f.read()

            # Decrypt AES session key
            cipher_rsa = PKCS1_OAEP.new(private_key)
            session_key = cipher_rsa.decrypt(enc_session_key)

            # Decrypt file contents using AES key
            with open(enc_file_path, 'rb') as f:
                nonce = f.read(16)
                tag = f.read(16)
                ciphertext = f.read()

            cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce)
            data = cipher_aes.decrypt_and_verify(ciphertext, tag)

            decrypted_filename = filename.replace('.enc', '')
            decrypted_path = f"{UPLOAD_FOLDER}/decrypted_{decrypted_filename}"

            with open(decrypted_path, 'wb') as f:
                f.write(data)

            flash(f"✅ File decrypted successfully: {decrypted_filename}", "success")
            return send_file(decrypted_path, as_attachment=True)

        except Exception as e:
            flash(f"❌ Decryption failed: {str(e)}", "danger")
            return redirect(url_for('download'))

    return render_template('download.html')

if __name__ == '__main__':
    app.run(debug=True)
