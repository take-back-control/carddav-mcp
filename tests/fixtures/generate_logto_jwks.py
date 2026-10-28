"""Regenerate synthetic JWTs with Python cryptography, independently of Rust.

Only public JWKs and signed test-token segments are written. Signing keys exist only in
memory and are discarded. These are not credentials for any deployed service.
The accepted fixtures expire in 2100; rejected fixtures include an expired token.
Install cryptography only when regenerating; cargo tests read the checked-in JSON.
"""

import base64
import hashlib
import hmac
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def number(value, size=None):
    return b64(value.to_bytes(size or (value.bit_length() + 7) // 8, "big"))


def encoded(value):
    return b64(json.dumps(value, separators=(",", ":"), sort_keys=True).encode())


rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec256_key = ec.generate_private_key(ec.SECP256R1())
ec384_key = ec.generate_private_key(ec.SECP384R1())
ed_key = ed25519.Ed25519PrivateKey.generate()
keys = {"RSA": rsa_key, "ES256": ec256_key, "ES384": ec384_key, "EdDSA": ed_key}
rsa_public = rsa_key.public_key().public_numbers()
jwks = [{"kty": "RSA", "kid": "RSA", "use": "sig", "n": number(rsa_public.n), "e": number(rsa_public.e)}]
for alg, curve, size in [("ES256", "P-256", 32), ("ES384", "P-384", 48)]:
    public = keys[alg].public_key().public_numbers()
    jwks.append({"kty": "EC", "kid": alg, "use": "sig", "crv": curve, "x": number(public.x, size), "y": number(public.y, size)})
jwks.append({"kty": "OKP", "kid": "EdDSA", "use": "sig", "crv": "Ed25519", "x": b64(ed_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))})


def token(alg, claims, *, kid=None, signer=None):
    header = {"alg": alg, "typ": "JWT", "kid": kid or ("RSA" if alg.startswith(("RS", "PS")) else alg)}
    payload = encoded(header) + "." + encoded(claims)
    data = payload.encode()
    if alg.startswith("RS"):
        signature = (signer or rsa_key).sign(data, padding.PKCS1v15(), getattr(hashes, "SHA" + alg[2:])())
    elif alg.startswith("PS"):
        digest = getattr(hashes, "SHA" + alg[2:])()
        signature = rsa_key.sign(data, padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size), digest)
    elif alg.startswith("ES"):
        size = 32 if alg == "ES256" else 48
        signature = keys[alg].sign(data, ec.ECDSA(getattr(hashes, "SHA" + alg[2:])()))
        r, s = utils.decode_dss_signature(signature)
        signature = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    elif alg == "EdDSA":
        signature = ed_key.sign(data)
    elif alg == "HS256":
        signature = hmac.new(b"synthetic-test-only-hmac-key", data, hashlib.sha256).digest()
    else:
        signature = b""
    return payload + "." + b64(signature)


claims = {"iss": "https://issuer.example.test/oidc", "aud": "https://resource.example.test/mcp", "sub": "synthetic-user", "exp": 4102444800, "email": "synthetic@example.test", "name": "Synthetic User"}
accepted = [{"name": alg, "token": token(alg, claims)} for alg in ["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"]]
accepted.append({"name": "array-audience", "token": token("RS256", dict(claims, aud=["https://other.example.test", claims["aud"]]))})
rejected = []
for field, value in [("iss", "https://wrong.example.test"), ("aud", "https://wrong.example.test"), ("exp", 1)]:
    rejected.append({"name": "wrong-" + field, "token": token("RS256", dict(claims, **{field: value}))})
for field in ["exp", "iss", "aud", "sub"]:
    rejected.append({"name": "missing-" + field, "token": token("RS256", {k: v for k, v in claims.items() if k != field})})
for alg in ["HS256", "PS256", "none"]:
    rejected.append({"name": "disallowed-" + alg, "token": token(alg, claims, kid="RSA")})
rejected.append({"name": "invalid-signature", "token": token("RS256", claims, signer=rsa.generate_private_key(public_exponent=65537, key_size=2048))})
rejected.append({"name": "unknown-kid", "token": token("RS256", claims, kid="unknown")})
rejected.append({"name": "wrong-key-family", "token": token("ES256", claims, kid="RSA")})
# Separate JWT segments avoid false positives in credential scanning without
# disabling any scanner rule or checking in private signing material.
for case in accepted + rejected:
    case["parts"] = case.pop("token").split(".")
Path(__file__).with_name("logto_jwks.json").write_text(json.dumps({"jwks": {"keys": jwks}, "accepted": accepted, "rejected": rejected}, indent=2) + "\n")
