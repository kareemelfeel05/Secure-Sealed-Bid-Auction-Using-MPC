# secret_sharing.py

import secrets


def share_value(x, p, n_shares=3):
   
    x_mod = x % p

    # from s of 1 to s of n-1
    shares = [secrets.randbelow(p) for _ in range(n_shares - 1)]

    # Last share makes the sum match x (mod p)
    last_share = (x_mod - sum(shares)) % p
    shares.append(last_share)

    return shares


def reconstruct(shares, p):
    return sum(shares) % p

def main():
    print("=== Testing Secret Sharing ===")

    p = 97  # A small prime for demonstration
    secret_value = 45
    print("Secret value:", secret_value)
    shares = share_value(secret_value, p)
    print("Shares:", shares)
    reconstructed = reconstruct(shares, p)
    print("Reconstructed value:", reconstructed)

if __name__ == "__main__":
    main()
