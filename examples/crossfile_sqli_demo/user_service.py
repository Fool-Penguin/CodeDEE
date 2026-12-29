"""Layer 2 (Service): forwards user input to repository, no HTTP source or SQL sink here."""
from user_repo import fetch_by_email


def lookup_user(raw_email: str):
    cleaned_email = raw_email.strip()
    return fetch_by_email(cleaned_email)
