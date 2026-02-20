from flask import Flask, render_template, request, jsonify
from zxcvbn import zxcvbn
import hashlib, requests

app = Flask(__name__)

def hibp_pwned_count(password: str) -> int:
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    res = requests.get(url, timeout=10)
    res.raise_for_status()
    for line in res.text.splitlines():
        sfx, count = line.split(":")
        if sfx == suffix:
            return int(count)
    return 0

def is_common_password(password: str, filepath="data/common_passwords.txt") -> bool:
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            common = set(line.strip() for line in f if line.strip())
        return password in common
    except FileNotFoundError:
        return False

@app.get("/")
def home():
    return render_template("index.html")

@app.post("/check")
def check():
    data = request.get_json(force=True)
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "Password is required"}), 400

    strength = zxcvbn(password)
    pwned = hibp_pwned_count(password)
    common = is_common_password(password)

    return jsonify({
        "score": strength["score"],
        "crack_times": strength["crack_times_display"],
        "feedback": strength["feedback"],
        "pwned_count": pwned,
        "is_common": common
    })

if __name__ == "__main__":
    app.run(debug=True)