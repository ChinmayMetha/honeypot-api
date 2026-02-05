# app.py
import re
import os
import json
from flask import Flask, request, jsonify, abort

API_KEY = os.environ.get("HONEYPOT_API_KEY", "changeme123")  # set a real key in env

app = Flask(__name__)

URL_RE = re.compile(r"https?://[^\s]+")
PHONE_RE = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\d{10,12})")
UPI_RE = re.compile(r"[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}")
BANK_ACC_RE = re.compile(r"\b\d{6,18}\b")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.I)

SCAM_KEYWORDS = [
    "transfer", "upi", "account", "immediate", "payment", "click", "verify",
    "otp", "password", "login", "bank", "refund", "prize", "winner", "loan"
]

def check_api_key(req):
    key = req.headers.get("x-api-key") or req.headers.get("authorization")
    if not key:
        return False
    if key.lower().startswith("bearer "):
        key = key.split(None,1)[1]
    return key == API_KEY

def extract_all(text):
    return {
        "urls": list(dict.fromkeys(URL_RE.findall(text))),
        "phone_numbers": list(dict.fromkeys(PHONE_RE.findall(text))),
        "upi_ids": list(dict.fromkeys(UPI_RE.findall(text))),
        "bank_accounts": list(dict.fromkeys(BANK_ACC_RE.findall(text))),
        "ifsc_codes": list(dict.fromkeys(IFSC_RE.findall(text)))
    }

def is_scam_by_rules(text):
    t = text.lower()
    kw_hits = sum(1 for k in SCAM_KEYWORDS if k in t)
    has_url = bool(URL_RE.search(text))
    has_upi = bool(UPI_RE.search(text))
    score = min(1.0, (kw_hits*0.15) + (0.25 if has_url else 0) + (0.25 if has_upi else 0))
    return score, (score >= 0.4)

@app.route("/honeypot/v1/scan", methods=["POST"])
def scan():

    if not check_api_key(request):
        return jsonify({"error": "unauthorized"}), 401

    if not request.is_json:
        return jsonify({"error": "expected application/json"}), 400

    body = request.get_json()
    message = body.get("message", "")

    if not message:
        return jsonify({"error": "missing message field"}), 400

    score, scam_flag = is_scam_by_rules(message)
    extracted = extract_all(message)

    def redact_list(lst):
        return [v[:3]+"..."+v[-3:] if len(v)>6 else "REDACTED" for v in lst]

    return jsonify({
        "is_scam": scam_flag,
        "confidence": round(score,2),
        "extracted": {
            "bank_accounts": redact_list(extracted["bank_accounts"]),
            "upi_ids": extracted["upi_ids"],
            "urls": extracted["urls"],
            "phone_numbers": extracted["phone_numbers"],
            "ifsc_codes": extracted["ifsc_codes"]
        },
        "raw_message": message
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT",5000)))
