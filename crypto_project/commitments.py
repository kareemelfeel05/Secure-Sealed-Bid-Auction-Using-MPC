import secrets


P = (1 << 64) - 59        # 64-bit prime
A = 0                     # curve coefficient
B = 2                     # curve coefficient

#inv
def mod_inv(x, p=P):
    return pow(x, p - 2, p)
#add
def ec_add(P1, P2):
   
    if P1 is None:return P2
    if P2 is None:return P1

    x1, y1 = P1
    x2, y2 = P2

    # point at infinity
    if x1 == x2 and (y1 + y2) % P == 0:
        return None

    if P1 == P2:
        # case 1: P1 == P2
        # s here is equal to lambda
        s = (3 * x1 * x1) * mod_inv((2 * y1) % P) % P
    else:
        # case 2: P1 != P2
        s = (y2 - y1) * mod_inv((x2 - x1) % P) % P

    x3 = (s * s - x1 - x2) % P
    y3 = (s * (x1 - x3) - y1) % P
    return [x3, y3]


def ec_mul(k, P0):
    
    result = None
    addend = P0.copy()

    while k > 0:
        if k & 1:
            result = ec_add(result, addend)
        addend = ec_add(addend, addend)
        k >>= 1

    return result


# ------------------------------------------------------------
# Generator point (must lie on the curve)
# ------------------------------------------------------------
# We choose a small point manually:
# x = 5
# y must satisfy y^2 = x^3 + 2
gx = 5
gy2 = (gx**3 + 2) % P
gy = pow(gy2, (P + 1) // 4, P)        # find square root modulo P

G = [gx, gy]

# Order is unknown but we will just use 64-bit random scalars
N = 1 << 64


# ------------------------------------------------------------
# Generate second generator H = α * G
# ------------------------------------------------------------
def generate_commitment_params():
    alpha = secrets.randbelow(N - 1) + 1
    H = ec_mul(alpha, G)
    return G, H, N


# ------------------------------------------------------------
# Pedersen commitment:  C = b*G + r*H
# ------------------------------------------------------------

def commit_bid(bid, G, H, N):
    b = bid % N
    r = secrets.randbelow(N - 1) + 1

    bG = ec_mul(b, G)
    rH = ec_mul(r, H)
    C = ec_add(bG, rH)

    return C, r


# ------------------------------------------------------------
# Verify: C == b*G + r*H ?
# ------------------------------------------------------------
def verify_commitment(C, bid, r, G, H, N):
    b = bid % N
    left = C
    right = ec_add(ec_mul(b, G), ec_mul(r, H))
    return left == right



def main():
    bid = 22
    f1 = generate_commitment_params()
    G, H, N = f1
    commitment, r = commit_bid(bid, G, H, N)
    is_valid = verify_commitment(commitment, bid, r, G, H, N)
    print("Commitment valid:", is_valid)

if __name__ == "__main__":
    main()
   
    
