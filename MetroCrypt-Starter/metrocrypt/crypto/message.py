from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
import os
MESSAGE_ID_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32


class MessageError(ValueError):
    """The encrypted message cannot be authenticated or decoded."""


class MessageTextError(MessageError):
    """The authenticated plaintext violates the message text format."""


def derive_key(my_private: X25519PrivateKey, peer_public: X25519PublicKey, msg_id: bytes) -> bytes:
    if not isinstance(msg_id, bytes) or len(msg_id) != MESSAGE_ID_BYTES:
        raise ValueError("Invalid message ID")

    shared_secret = my_private.exchange(peer_public)

    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=msg_id,
        info=b"MetroCrypt/v1"
    ).derive(shared_secret)


def associated_data(msg_id: bytes, a: int, b: int) -> bytes:
    if len(msg_id) != MESSAGE_ID_BYTES:
        raise ValueError("Invalid message ID length")

    if not (0 <= a <= 65535 and 0 <= b <= 65535):
        raise ValueError("Invalid station code")

    return msg_id + a.to_bytes(2, "big") + b.to_bytes(2, "big")
    


def seal(key: bytes, message: str, aad: bytes) -> tuple[bytes, bytes, bytes]:
    # TODO: Encode the text as UTF-8 and generate a fresh 12-byte nonce.
    # TODO: Encrypt with AES-256-GCM and return (nonce, ciphertext, separate 16-byte tag).
    raise NotImplementedError


def open_message(key: bytes, nonce: bytes, c: bytes, tag: bytes, aad: bytes) -> str:
    # TODO: Check field lengths and authenticate with the original nonce, ciphertext, tag and AAD.
    # TODO: Convert an authentication failure to MessageError, then decode authenticated UTF-8.
    # TODO: Raise MessageTextError if the authenticated bytes are not valid UTF-8.
    raise NotImplementedError