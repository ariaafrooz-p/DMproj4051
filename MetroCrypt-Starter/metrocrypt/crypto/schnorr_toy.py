"""Small-integer exercises for the proposal's teaching examples."""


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

def verify_equation(p: int, q: int, g: int, y: int, r: int, e: int, s: int) -> bool:
    # TODO: Check group and scalar ranges, then compare the two sides of the Schnorr equation.
    raise NotImplementedError


class ToySigner:
    def __init__(self, x: int):
        # TODO: Validate the toy private scalar, set the public value and track unused toy nonces.
        raise NotImplementedError

    def sign(self, message: bytes) -> tuple[int, int]:
        # TODO: Reserve a fresh toy nonce, hash the commitment and message to form the challenge.
        # TODO: Build the response and fail clearly once the finite nonce pool has been used up.
        raise NotImplementedError


def verify(y: int, message: bytes, signature: tuple[int, int]) -> bool:
    # TODO: Rebuild the challenge and verify the commitment and response.
    raise NotImplementedError