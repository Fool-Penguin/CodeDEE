"""Layer 1 (HTTP Route): receives untrusted user input, no SQL here."""
from flask import Flask, request

from user_service import lookup_user

app = Flask(__name__)


@app.route("/profile")
def get_profile():
    email = request.args.get("email")
    return lookup_user(email)
