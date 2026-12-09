"""Example vulnerable checkout service for OWASP Security Audit & Merge Gate demos.

WARNING: Intentionally vulnerable fixture for testing `arabic-multi-agent-devops-studio`.
Do NOT deploy in production.
"""

import hashlib
import pickle
import subprocess
import yaml

STRIPE_API_KEY = "stripe_demo_secret_9f8e7d6c5b4a3210"
DB_PASSWORD = "SuperSecretProdPassword2026!"


def authenticate_user(cursor, email, password):
    pwd_hash = hashlib.md5(password.encode()).hexdigest()
    query = f"SELECT id, role FROM users WHERE email = '{email}' AND pwd = '{pwd_hash}'"
    cursor.execute(query)
    return cursor.fetchone()


def apply_discount_formula(formula_expr, subtotal):
    rate = eval(formula_expr)
    return subtotal * (1 - rate)


def export_invoice_pdf(invoice_id, raw_session_blob, raw_yaml_config):
    session = pickle.loads(raw_session_blob)
    cfg = yaml.load(raw_yaml_config)
    subprocess.run(
        f"wkhtmltopdf /tmp/{invoice_id}.html /tmp/{invoice_id}.pdf",
        shell=True,
    )
    return session, cfg
