"""Small-integer exercises for the proposal's teaching examples."""


import hashlib # محاسبه هش SHA-256


P, Q, G = 23, 11, 2


# TODO: Compute the two public values and the shared value with modular exponentiation.
def diffie_hellman(p: int, g: int, alpha: int, beta: int) -> tuple[int, int, int]:
    # مقدار عمومی شخص اول
    public_alpha = pow(g, alpha, p)
    # مقدار عمومی شخص دوم
    public_beta = pow(g, beta, p)
    # محاسبه کلید مشترک از طریق شخص اول
    shared_alpha = pow(public_beta, alpha, p)
    # محاسبه کلید مشترک از طریق شخص دوم
    shared_beta = pow(public_alpha, beta, p)

    if shared_alpha != shared_beta:
        raise ValueError("Shared keys do not match")

    return public_alpha, public_beta, shared_alpha


# TODO: Check group and scalar ranges, then compare the two sides of the Schnorr equation.
def verify_equation(p: int, q: int, g: int, y: int, r: int, e: int, s: int) -> bool:

    # g^s ≡ r ∙ y^e (mod p)

    if p <= 2 or q <= 1:
        return False

    if not (1 <= g < p and 1 <= y < p and 1 <= r < p):
        return False

    if not (0 <= e < q and 0 <= s < q):
        return False

    if pow(g, q, p) != 1:
        return False

    if pow(y, q, p) != 1 or pow(r, q, p) != 1:
        return False

    left = pow(g, s, p)
    right = (r * pow(y, e, p)) % p

    return left == right


class ToySigner:
    # TODO: Validate the toy private scalar, set the public value and track unused toy nonces.
    def __init__(self, x: int):
        # اعتبار سنجی کلید خصوصی
        if not isinstance(x, int) or isinstance(x, bool) or not (1 <= x < Q):
            raise ValueError("Private key must be between 1 and Q-1")
        # ذخیره کلید خصوصی
        self.x = x
        # ساخت کلید عمومی
        self.public = pow(G, x, P)
        # ساخت مجموعه نانس های استفاده نشده
        self._unused_nonces = set(range(1, Q))

    # TODO: Reserve a fresh toy nonce, hash the commitment and message to form the challenge.
    # TODO: Build the response and fail clearly once the finite nonce pool has been used up.
    def sign(self, message: bytes) -> tuple[int, int]:
        if not isinstance(message, bytes):
            raise TypeError("Message must be bytes")

        if len(self._unused_nonces) == 0:
            raise ValueError("No unused nonces remaining")

        nonce = min(self._unused_nonces)
        self._unused_nonces.remove(nonce)

        r = pow(G, nonce, P)
        # r.to_bytes(length, byteorder) / length -> 1 byte -> 0 <= max r = 22 , p = 23 <= 255
        challenge_data = r.to_bytes(1, "big") + message
        e = int.from_bytes(hashlib.sha256(challenge_data).digest(), "big") % Q
        # r -> byte -> +message -> bit -> byte -> int -> Q
        s = (nonce + e * self.x) % Q

        return r, s


# TODO: Rebuild the challenge and verify the commitment and response.
def verify(y: int, message: bytes, signature: tuple[int, int]) -> bool:
    if not isinstance(message, bytes):
        return False

    if not isinstance(signature, tuple) or len(signature) != 2:
        return False

    r, s = signature

    if not isinstance(r, int) or isinstance(r, bool):
        return False

    if not isinstance(s, int) or isinstance(s, bool):
        return False

    if not (1 <= r < P and 0 <= s < Q):
        return False

    challenge_data = r.to_bytes(1, "big") + message
    e = int.from_bytes(hashlib.sha256(challenge_data).digest(), "big") % Q

    return verify_equation(P, Q, G, y, r, e, s)