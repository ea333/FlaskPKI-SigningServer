#!/usr/bin/env python3
import os
import tempfile
import subprocess
from datetime import datetime
from pathlib import Path
from flask import Flask, request, send_file, render_template, redirect, url_for, flash, session
from werkzeug.utils import secure_filename
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding
from cryptography.hazmat.primitives.serialization.pkcs7 import PKCS7SignatureBuilder, PKCS7Options

PRIVATE_KEY_PATH = os.environ.get("SIGNING_PRIVATE_KEY", "/etc/apache2/myCA/server/server.key")
CERT_PATH        = os.environ.get("SIGNING_CERT",        "/etc/apache2/myCA/server/server.crt")
CA_CERT_PATH     = os.environ.get("SIGNING_CA_CERT",     "/etc/apache2/myCA/root/rootCA.pem")
CHAIN_PATH       = os.environ.get("SIGNING_CHAIN",       "/etc/apache2/myCA/server/server-chain.crt")

MAX_CONTENT_LENGTH = 16 * 1024 * 1024
ALLOWED_EXTENSIONS = {"pdf", "txt", "docx", "xlsx", "csv", "json", "xml", "png", "jpg", "jpeg"}


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-key-change-me")

with open(PRIVATE_KEY_PATH, "rb") as f:
    _PRIVATE_KEY = load_pem_private_key(f.read(), password=None)

with open(CERT_PATH, "rb") as f:
    _CERT = x509.load_pem_x509_certificate(f.read())

_CHAIN_CERTS = []
if os.path.exists(CHAIN_PATH):
    with open(CHAIN_PATH, "rb") as f:
        from cryptography.x509 import load_pem_x509_certificates
        _CHAIN_CERTS = load_pem_x509_certificates(f.read())


def _allowed(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def _cert_common_name(cert: x509.Certificate) -> str:
    try:
        from cryptography.x509.oid import NameOID
        return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except Exception:
        return "(no CN)"

def _issuer_common_name(cert: x509.Certificate) -> str:
    try:
        from cryptography.x509.oid import NameOID

        return cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except Exception:
        return "(no issuer CN)"

def _cert_summary(cert: x509.Certificate) -> dict:
    try:
        algo = cert.signature_hash_algorithm.name
    except Exception:
        algo = "unknown"
    return {
        "subject": cert.subject.rfc4514_string(),
        "subject_cn": _cert_common_name(cert),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_cn": _issuer_common_name(cert),
        "serial_number": str(cert.serial_number),
        "not_before": cert.not_valid_before.isoformat(),
        "not_after": cert.not_valid_after.isoformat(),
        "signature_algorithm": algo,
    }

def _extract_pems_from_openssl_output(pem_blob: str) -> list:
    pems = []
    cur = []
    in_pem = False
    for line in pem_blob.splitlines():
        if line.strip().startswith("-----BEGIN CERTIFICATE-----"):
            in_pem = True
            cur = [line]
        elif line.strip().startswith("-----END CERTIFICATE-----"):
            cur.append(line)
            pems.append("\n".join(cur) + "\n")
            in_pem = False
            cur = []
        elif in_pem:
            cur.append(line)
    return pems


@app.route("/")
def index():
    last_sign = session.pop("last_sign", None)
    last_verify = session.pop("last_verify", None)

    return render_template(
        "index.html",
        cert_cn=_cert_common_name(_CERT),
        intermediates=[_cert_common_name(c) for c in _CHAIN_CERTS],
        allowed=", ".join(sorted(ALLOWED_EXTENSIONS)),
        last_sign=last_sign,
        last_verify=last_verify,
    )


@app.route("/sign", methods=["POST"])
def sign():
    if "file" not in request.files:
        flash("No file part in request", "err")
        return redirect(url_for("index"))

    file = request.files["file"]
    if file.filename == "":
        flash("No file selected", "err")
        return redirect(url_for("index"))

    filename = secure_filename(file.filename)
    if not _allowed(filename):
        flash(f"File type not allowed: {filename}", "err")
        return redirect(url_for("index"))

    attach = request.form.get("attach", "off") == "on"
    data = file.read()

    builder = PKCS7SignatureBuilder().set_data(data).add_signer(
        _CERT, _PRIVATE_KEY, hashes.SHA256()
    )

    for icert in _CHAIN_CERTS:
        builder = builder.add_certificate(icert)

    options = [PKCS7Options.Binary]
    if not attach:
        options.append(PKCS7Options.DetachedSignature)
    signature_der = builder.sign(Encoding.DER, options)

    metadata = {
        "signed_file": filename,
        "signer": _cert_common_name(_CERT),
        "signer_subject": _CERT.subject.rfc4514_string(),
        "issuer": _issuer_common_name(_CERT),
        "issuer_subject": _CERT.issuer.rfc4514_string(),
        "serial_number": str(_CERT.serial_number),
        "signature_algorithm": "sha256",
        "attached": bool(attach),
        "timestamp_utc": datetime.utcnow().isoformat() + "Z",
        "chain_embedded": len(_CHAIN_CERTS) > 0,
    }

    ext = ".p7m" if attach else ".p7s"
    sig_name = filename + ext
    tmp = tempfile.NamedTemporaryFile(delete=False)
    try:
        tmp.write(signature_der)
        tmp.flush()
        session["last_sign"] = metadata
        return send_file(tmp.name, as_attachment=True, download_name=sig_name, mimetype="application/pkcs7-signature")
    finally:
        tmp.close()



@app.route("/verify", methods=["POST"])
def verify():
    if "file" not in request.files or "sig" not in request.files:
        flash("Both file and .p7s signature are required", "err")
        return redirect(url_for("index"))

    f = request.files["file"]
    s = request.files["sig"]
    if f.filename == "" or s.filename == "":
        flash("Invalid uploads", "err")
        return redirect(url_for("index"))

    with tempfile.TemporaryDirectory() as td:
        file_path = Path(td) / secure_filename(f.filename)
        sig_path  = Path(td) / secure_filename(s.filename)
        f.save(file_path)
        s.save(sig_path)

        ext = sig_path.suffix.lower()

        if ext == ".p7m":
            cmd = [
                "openssl", "smime", "-verify",
                "-in", str(sig_path), "-inform", "DER",
                "-CAfile", CA_CERT_PATH,
                "-purpose", "any",
                "-out", os.devnull,
            ]
        else:
            cmd = [
                "openssl", "smime", "-verify",
                "-in", str(sig_path), "-inform", "DER",
                "-content", str(file_path),
                "-CAfile", CA_CERT_PATH,
                "-purpose", "any",
                "-out", os.devnull,
            ]
        try:
            subprocess.check_output(cmd, stderr=subprocess.STDOUT)
            verify_ok = True
            flash("Signature is VALID and chains to the provided Root CA.", "ok")
        except subprocess.CalledProcessError as e:
            output = e.output.decode(errors="ignore").strip()
            flash(f"Verification FAILED. Details: {output}", "err")
            verify_ok = False

        certs_info = []
        try:
            pkcs7_cmd = ["openssl", "pkcs7", "-print_certs", "-in", str(sig_path), "-inform", "DER"]
            out = subprocess.check_output(pkcs7_cmd, stderr=subprocess.STDOUT)
            pem_blob = out.decode(errors="ignore")
            for pem in _extract_pems_from_openssl_output(pem_blob):
                try:
                    cert = x509.load_pem_x509_certificate(pem.encode())
                    certs_info.append(_cert_summary(cert))
                except Exception:
                    continue
        except subprocess.CalledProcessError:
            pass

        verify_metadata = {
            "verified": verify_ok,
            "signed_file": secure_filename(f.filename),
            "signature_file": secure_filename(s.filename),
            "checked_at_utc": datetime.utcnow().isoformat() + "Z",
            "signer_certificates": certs_info,
        }

        session["last_verify"] = verify_metadata

    return redirect(url_for("index"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"[*] Starting Signing Server on http://127.0.0.1:{port} (dev mode)")
    app.run(host="127.0.0.1", port=port, debug=True)
