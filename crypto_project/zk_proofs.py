# zk_proofs.py

import secrets


# -------------------------------------------------------------
# Helper: two's complement decomposition
# -------------------------------------------------------------
def decompose_difference_64(a: int, b: int) -> list[int]:
    """
    Decompose (a - b) mod 2^64 into bits, LSB first.
    """
    difference = a - b
    if difference < 0:
        twos_comp = (1 << 64) + difference
    else:
        twos_comp = difference

    twos_comp &= (1 << 64) - 1
    return [(twos_comp >> i) & 1 for i in range(64)]


# -------------------------------------------------------------
# PROOF GENERATION
# -------------------------------------------------------------
def generate_range_proof(a: int, b: int, p: int, q: int, g: int, h: int):
 

    bits = decompose_difference_64(a, b)

    # Aggregate randomness
    r_list = [secrets.randbelow(q) for _ in range(64)]

    r_general = 0
    for i in range(64):
        r_general += r_list[i] * (1 << i)
    r_general_mod = r_general % q

    # Per-bit commitments Ci = g^{bit_i} h^{r_i}
    per_bit_commits = []
    for i in range(64):
        Ci = (pow(g, bits[i], p) * pow(h, r_list[i], p)) % p
        per_bit_commits.append(Ci)

    # Main commitment C = g^a * h^r
    main_commit = (pow(g, a % q, p) * pow(h, r_general_mod, p)) % p

    return {
        "bits": bits,
        "per_bit_commits": per_bit_commits,
        "main_commit": main_commit,
        "r_general": r_general_mod,
        "a": a,
        "b": b
    }


# -------------------------------------------------------------
# MIN-BOUND VERIFICATION: check bid >= threshold
# -------------------------------------------------------------
def verify_min(main_commit: int, per_bit_commits: list[int],
               bid: int, threshold: int, p: int, g: int) -> bool:
    """
    Verify that bid >= threshold.
    i.e., verify (bid - threshold) >= 0
    """

    g_inv = pow(g, p - 2, p)

    # LHS = g^(bid - threshold) * h^r
    left = (main_commit * pow(g_inv, threshold, p)) % p

    # RHS = Π Ci^(2^i)
    right = 1
    for i, Ci in enumerate(per_bit_commits):
        right = (right * pow(Ci, 1 << i, p)) % p

    return left == right


# -------------------------------------------------------------
# MAX-BOUND VERIFICATION: check bid <= max_threshold
# -------------------------------------------------------------
def verify_max(main_commit: int, per_bit_commits: list[int],
               threshold: int, bid: int, p: int, g: int) -> bool:
   

    g_inv = pow(g, p - 2, p)

    # LHS = g^(threshold - bid) * h^r
    left = (main_commit * pow(g_inv, bid, p)) % p

    # RHS = Π Ci^(2^i)
    right = 1
    for i, Ci in enumerate(per_bit_commits):
        right = (right * pow(Ci, 1 << i, p)) % p

    return left == right


# -------------------------------------------------------------
# COMBINED RANGE VERIFICATION (MIN & MAX)
# -------------------------------------------------------------
def verify_range(proof_min, proof_max, bid, min_threshold, max_threshold, p, g):
    

    ok1 = verify_min(
        main_commit=proof_min["main_commit"],
        per_bit_commits=proof_min["per_bit_commits"],
        bid=bid,
        threshold=min_threshold,
        p=p, g=g
    )

    ok2 = verify_max(
        main_commit=proof_max["main_commit"],
        per_bit_commits=proof_max["per_bit_commits"],
        threshold=max_threshold,
        bid=bid,
        p=p, g=g
    )

    return ok1 and ok2


# -------------------------------------------------------------
# SELF-TEST
# -------------------------------------------------------------
if __name__ == "__main__":
    bid = 20
    min_t = 15
    max_t = 30

    p = 47; q = 46; g = 5; h = 7

    # MIN CHECK: prove bid >= min_t
    proof_min = generate_range_proof(bid, min_t, p, q, g, h)
    print("MIN valid? ", verify_min(proof_min["main_commit"],
                                     proof_min["per_bit_commits"],
                                     bid, min_t, p, g))

    # MAX CHECK: prove max_threshold >= bid
    proof_max = generate_range_proof(max_t, bid, p, q, g, h)
    print("MAX valid? ", verify_max(proof_max["main_commit"],
                                     proof_max["per_bit_commits"],
                                     max_t, bid, p, g))

    print("Combined range? ", verify_range(proof_min, proof_max, bid, min_t, max_t, p, g))
