# auction.py

import secrets
from Crypto.Util.number import getPrime

from zk_proofs import (
    generate_range_proof,
    verify_min,
    verify_max,
)
from secretsharing import share_value
from mpc import mpc_argmax

# Import your EC Pedersen commitment system
from commitments import (
    generate_commitment_params,
    commit_bid,
    verify_commitment
)


# -------------------------------------------------------
# Pedersen (EC) Commitment Parameters
# -------------------------------------------------------

# G, H are EC points; N is the scalar field for multipliers
G, H, N = generate_commitment_params()


# -------------------------------------------------------
# ZK RANGE PROOF PARAMETERS (integer modulus)
# -------------------------------------------------------

def generate_params():
    
    p = getPrime(128)
    q = p - 1
    g = secrets.randbelow(p - 1) + 1
    h = secrets.randbelow(p - 1) + 1
    return p, q, g, h

p, q, g, h = generate_params()


# -------------------------------------------------------
# Bid Range
# -------------------------------------------------------

MIN_BID = 100
MAX_BID = 10000


# -------------------------------------------------------
# Storage
# -------------------------------------------------------

BIDDERS = {}                  # bidder data
SERVER_SHARES = [{}, {}, {}]  # 3 servers


# -------------------------------------------------------
# REGISTER BIDDER
# -------------------------------------------------------

def register_bidder(bidder_id, bid):

    print(f"\n[>] Registering bidder {bidder_id} with bid = {bid}")

   
    commitment, r = commit_bid(bid, G, H, N)

    

    proof_min = generate_range_proof(
        a=bid,
        b=MIN_BID,
        p=p, q=q, g=g, h=h
    )

    # verify at server side
    ok_min = verify_min(
        main_commit=proof_min["main_commit"],
        per_bit_commits=proof_min["per_bit_commits"],
        bid=bid,
        threshold=MIN_BID,
        p=p,
        g=g
    )
    
    if not ok_min:
        print(f"[X] Bidder {bidder_id} rejected: MIN proof failed.")
        return

    # ---------------------------------------------------
    # 3) ZK Proof: bid <= MAX_BID
    # (prove MAX_BID – bid >= 0)
    # ---------------------------------------------------
    # done at client side and output sent to server
    proof_max = generate_range_proof(
        a=MAX_BID,
        b=bid,
        p=p, q=q, g=g, h=h
    )
    # verify at server side
    ok_max = verify_max(
        main_commit=proof_max["main_commit"],
        per_bit_commits=proof_max["per_bit_commits"],
        threshold=MAX_BID,
        bid=bid,
        p=p,
        g=g
    )

    if not ok_max:
        print(f"[X] Bidder {bidder_id} rejected: MAX proof failed.")
        return
    
     # Optional: verify correctness that the bid claimed matches the commitment
    if not verify_commitment(commitment, bid, r, G, H, N):
        print("[X] Commitment verification failed.")
        return

    print(f"[+] EC Commitment for {bidder_id}: {commitment}")

    # ---------------------------------------------------
    # 4) Secret-share bid for MPC
    # ---------------------------------------------------
    #done at client side and shares sent to servers
    shares = share_value(bid, p, n_shares=3)

    for server_id in range(3):
        SERVER_SHARES[server_id][bidder_id] = shares[server_id]

    # ---------------------------------------------------
    # 5) Store bidder info
    # ---------------------------------------------------
    BIDDERS[bidder_id] = {
        "bid": bid,
        "commitment": commitment,
        "r": r,
        "proof_min": proof_min,
        "proof_max": proof_max
    }

    print(f"[OK] Bidder {bidder_id} registered successfully.")


# -------------------------------------------------------
# RUN AUCTION
# -------------------------------------------------------

def run_auction():

    if len(BIDDERS) == 0:
        print("[X] No valid bidders. Auction aborted.")
        return None, None

    bidder_ids = list(BIDDERS.keys())

    # Build share table for MPC

    share_dict = {
        bidder_id: [
            SERVER_SHARES[0][bidder_id],
            SERVER_SHARES[1][bidder_id],
            SERVER_SHARES[2][bidder_id],
        ]
        for bidder_id in bidder_ids
    }


    # MPC argmax
    winner, winning_bid = mpc_argmax(bidder_ids, share_dict, p)

    print("\n===== AUCTION RESULT =====")
    print("Winner:", winner)
    print("Winning Bid:", winning_bid)
    print("==========================")

    return winner, winning_bid


# -------------------------------------------------------
# DEMO
# -------------------------------------------------------

if __name__ == "__main__":
    register_bidder("Alice", 3000)
    register_bidder("Bob", 4000)
    register_bidder("Charlie", 2000)
    register_bidder("Mallory", 4005)     # fails ZK MIN → ignored
    register_bidder("Eve", 12000)      # fails ZK MAX → ignored
    register_bidder("karem", 4005)

    run_auction()
