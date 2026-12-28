"""
Protocole SecureNav v2 : RSA-OAEP-SHA256 + HKDF-SHA256 + AES-256-GCM.

Le client tire un secret de 32 octets par requête et l'envoie chiffré en RSA.
Les deux côtés en dérivent une clé par sens : la clé de réponse ne circule
donc jamais, et une réponse ne peut correspondre qu'à sa propre requête.

Requête : "SNV2" | kid (8) | horodatage ms (u64) | len(ek) (u16) | ek | iv (12) | chiffré
Réponse : "SNR2" | iv (12) | chiffré

Tout ce qui précède l'iv est authentifié (AAD). Le clair est toujours :
    len(meta) (u32) | meta JSON UTF-8 | corps brut

Métadonnées de requête : m méthode, p chemin, h en-têtes, c cookies.
Métadonnées de réponse : s statut, h en-têtes, c liste de Set-Cookie.

Implémentation jumelle : Client/extension_chrome/crypto/protocol.js
"""

import hashlib
import json
import os
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from shared_crypto.exceptions import ProtocolError

VERSION = 2
REQUEST_MAGIC = b"SNV2"
RESPONSE_MAGIC = b"SNR2"
KID_SIZE = 8
IV_SIZE = 12
TAG_SIZE = 16
SECRET_SIZE = 32
MAX_META_SIZE = 64 * 1024

_HEADER = struct.Struct(">4s8sQH")
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


@dataclass(frozen=True)
class SessionKeys:
    """Clés dérivées du secret d'une requête."""

    request: bytes
    response: bytes
    replay_id: bytes


@dataclass(frozen=True)
class RequestFrame:
    """Requête découpée, encore chiffrée."""

    kid: bytes
    timestamp_ms: int
    encrypted_secret: bytes
    iv: bytes
    ciphertext: bytes
    aad: bytes


def spki_bytes(public_key: RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def key_id(spki: bytes) -> bytes:
    """Identifiant court d'une clé publique (8 premiers octets de son SHA-256)."""
    return hashlib.sha256(spki).digest()[:KID_SIZE]


def derive_keys(secret: bytes) -> SessionKeys:
    if len(secret) != SECRET_SIZE:
        raise ProtocolError("decryption_failed")

    def expand(label: bytes, length: int) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=length, salt=None, info=b"SecureNav v2 " + label
        ).derive(secret)

    return SessionKeys(expand(b"request", 32), expand(b"response", 32), expand(b"replay-id", 16))


def pack_payload(meta: dict, body: bytes) -> bytes:
    encoded = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return struct.pack(">I", len(encoded)) + encoded + body


def unpack_payload(payload: bytes) -> tuple[dict, bytes]:
    if len(payload) < 4:
        raise ProtocolError("invalid_payload")
    size = struct.unpack_from(">I", payload)[0]
    if size > MAX_META_SIZE or 4 + size > len(payload):
        raise ProtocolError("invalid_payload")
    try:
        meta = json.loads(payload[4 : 4 + size])
    except (ValueError, RecursionError):
        raise ProtocolError("invalid_payload") from None
    if not isinstance(meta, dict):
        raise ProtocolError("invalid_payload")
    return meta, payload[4 + size :]


def parse_request(frame: bytes) -> RequestFrame:
    if len(frame) < _HEADER.size:
        raise ProtocolError("malformed_frame")
    magic, kid, timestamp_ms, secret_size = _HEADER.unpack_from(frame)
    aad_end = _HEADER.size + secret_size
    if magic != REQUEST_MAGIC or len(frame) < aad_end + IV_SIZE + TAG_SIZE:
        raise ProtocolError("malformed_frame")
    return RequestFrame(
        kid=kid,
        timestamp_ms=timestamp_ms,
        encrypted_secret=frame[_HEADER.size : aad_end],
        iv=frame[aad_end : aad_end + IV_SIZE],
        ciphertext=frame[aad_end + IV_SIZE :],
        aad=frame[:aad_end],
    )


def open_request(frame: RequestFrame, keys: SessionKeys) -> tuple[dict, bytes]:
    try:
        payload = AESGCM(keys.request).decrypt(frame.iv, frame.ciphertext, frame.aad)
    except InvalidTag:
        raise ProtocolError("decryption_failed") from None
    return unpack_payload(payload)


def seal_response(keys: SessionKeys, meta: dict, body: bytes) -> bytes:
    iv = os.urandom(IV_SIZE)
    sealed = AESGCM(keys.response).encrypt(iv, pack_payload(meta, body), RESPONSE_MAGIC)
    return RESPONSE_MAGIC + iv + sealed


def seal_request(
    public_key: RSAPublicKey, meta: dict, body: bytes, timestamp_ms: int | None = None
) -> tuple[bytes, SessionKeys]:
    """Côté client. Utilisé par les tests et les clients non-navigateur."""
    secret = os.urandom(SECRET_SIZE)
    keys = derive_keys(secret)
    encrypted = public_key.encrypt(secret, OAEP)
    now = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
    aad = _HEADER.pack(REQUEST_MAGIC, key_id(spki_bytes(public_key)), now, len(encrypted))
    aad += encrypted
    iv = os.urandom(IV_SIZE)
    return aad + iv + AESGCM(keys.request).encrypt(iv, pack_payload(meta, body), aad), keys


def open_response(keys: SessionKeys, frame: bytes) -> tuple[dict, bytes]:
    """Côté client. Utilisé par les tests et les clients non-navigateur."""
    if frame[:4] != RESPONSE_MAGIC or len(frame) < 4 + IV_SIZE + TAG_SIZE:
        raise ProtocolError("malformed_frame")
    try:
        payload = AESGCM(keys.response).decrypt(frame[4:16], frame[16:], RESPONSE_MAGIC)
    except InvalidTag:
        raise ProtocolError("decryption_failed") from None
    return unpack_payload(payload)
