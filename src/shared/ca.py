import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import pki_lib as pki


def init_ca():
    if os.path.exists(pki.CA_CERT) or os.path.exists(pki.CA_PRIV):
        print("CA files already exist. Not overwriting them.")
        return

    key, cert = pki.make_ca()
    pki.save_private_key(key, pki.CA_PRIV)
    pki.save_cert(cert, pki.CA_CERT)
    print("Trusted Certificate Authority created successfully.")


def issue_alice():
    if not os.path.exists(pki.CA_PRIV) or not os.path.exists(pki.CA_CERT):
        sys.exit("CA not initialised. Run 'python src/ca/ca.py init' first.")

    if os.path.exists(pki.ALICE_CERT):
        sys.exit("Alice already has a certificate. Not overwriting it.")

    ca_key = pki.load_private_key(pki.CA_PRIV)
    ca_cert = pki.load_cert(pki.CA_CERT)

    alice_key, _ = pki.ensure_alice_keys()

    cert = pki.issue_cert(
        ca_key,
        ca_cert,
        "Alice",
        alice_key.public_key()
    )

    pki.save_cert(cert, pki.ALICE_CERT)
    print("Alice's CA-signed certificate created successfully.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python src/ca/ca.py [init|issue]")

    if sys.argv[1] == "init":
        init_ca()
    elif sys.argv[1] == "issue":
        issue_alice()
    else:
        sys.exit("Unknown command. Use 'init' or 'issue'.")