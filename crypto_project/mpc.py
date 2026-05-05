# mpc.py
#
# All operations assume 3-party additive secret sharing modulo p.
#
# A value x is shared as:
#   x1 + x2 + x3 ≡ x (mod p)
#
# Each function below operates on 3 shares per value:
#   a = [a1, a2, a3]
#   b = [b1, b2, b3]
#
# Result is also 3 shares.


# ------------------------------------------------------------
# ADDITION: (a + b) share-wise
# ------------------------------------------------------------
def mpc_add(a_shares, b_shares, p):
 
    return [(a_shares[i] + b_shares[i]) % p for i in range(3)]


# ------------------------------------------------------------
# SUBTRACTION: (a - b) share-wise
# ------------------------------------------------------------
def mpc_sub(a_shares, b_shares, p):
    """
    Each server locally computes:
        ci = ai - bi mod p
    """
    return [(a_shares[i] - b_shares[i]) % p for i in range(3)]


# ------------------------------------------------------------

# ------------------------------------------------------------
def mpc_mult(a_shares, b_shares, p):

    return [(a_shares[i] * b_shares[i]) % p for i in range(3)]


# ------------------------------------------------------------

# ------------------------------------------------------------
def mpc_compare(a_shares, b_shares, p):
    
    diffs = [(a_shares[i] - b_shares[i]) % p for i in range(3)]

    diff = sum(diffs) % p

    # Handle signed interpretation:
    # If diff > p/2 → treat as negative
    if diff > p // 2:
        signed = diff - p
    else:
        signed = diff

    # Step 4: return comparison
    return 1 if signed > 0 else -1


# ------------------------------------------------------------
# ARGMAX: Find the maximum among many bidders
# ------------------------------------------------------------
def mpc_argmax(bidder_ids, share_dict, p):
    
    # Start with the first bidder as the "current max"
    winner = bidder_ids[0]
    winner_shares = share_dict[winner]

    # Compare each bidder with current max
    for bidder in bidder_ids[1:]:
        shares = share_dict[bidder]

        comp = mpc_compare(shares, winner_shares, p)   # 1 if bidder > winner

        if comp == 1:
            winner = bidder
            winner_shares = shares

    # Reconstruct winning bid in clear
    winning_bid = sum(winner_shares) % p

    return winner, winning_bid

# ------------------------------------------------------------
def main():
    print("=== Testing MPC Functions ===")

    p = 97  # A small prime for demonstration

    # Example values
    a = 45
    b = 30

    # Secret sharing
    a_shares = [20, 15, 10]  # 20 + 15 + 10 ≡ 45 (mod 97)
    b_shares = [10, 10, 10]  # 10 + 10 + 10 ≡ 30 (mod 97)

    print("\na shares:", a_shares)
    print("b shares:", b_shares)

    # Addition
    c_shares = mpc_add(a_shares, b_shares, p)
    print("\nAddition (a + b) shares:", c_shares)
    print("Reconstructed c:", sum(c_shares) % p)

    # Subtraction
    d_shares = mpc_sub(a_shares, b_shares, p)
    print("\nSubtraction (a - b) shares:", d_shares)
    print("Reconstructed d:", sum(d_shares) % p)

    # Multiplication
    e_shares = mpc_mult(a_shares, b_shares, p)
    print("\nMultiplication (a * b) shares:", e_shares)
    print("Reconstructed e:", sum(e_shares) % p)

    # Comparison
    comp_result = mpc_compare(a_shares, b_shares, p)
    print("\nComparison result (1 if a > b, -1 if b >= a):", comp_result)

    # Argmax example
    bidder_ids = ['Alice', 'Bob', 'Charlie', 'karem']
    share_dict = {
        'Alice': [30, 20, 10],     # total 60
        'Bob':   [25, 25, 15],     # total 65
        'Charlie':[20, 30, 20],    # total 70
        'karem': [80, 10, 5]       # total 55

    }
    winner_id, winning_bid = mpc_argmax(bidder_ids, share_dict, p)
    print("\nArgmax winner ID:", winner_id)
    print("Winning bid (clear):", winning_bid)

if __name__ == "__main__":
    main()