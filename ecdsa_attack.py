import secrets
import hashlib
import csv

# secp256k1 curve parameters (the public, standard constants for Bitcoin's curve)
# Curve equation: y^2 = x^3 + 7 (mod p)

p  = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F  # the field prime
a  = 0
b  = 7 

# The generator point G = (Gx, Gy) - the agreed-on starting point on the curve

Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# --- Test: does G actually lie on the curve? ---
# If our constants are right, then Gy^2 and (Gx^3 + 7) must be equal, mod p.
left  = (Gy * Gy) % p
right = (Gx**3 + 7) % p
print("Is G on the curve?", left == right)

def inverse_mod(x, m):
    """Modular inverse: the number that 'undoes' x under multiplication mod m. 
    We need this because you can't just 'divide' in modular arithmetic."""
    return pow(x,-1, m)

def point_add(P, Q):
    """Add two points P and Q on the curve. We use None to mean the
    'point at infinity' - the curve's version of zero."""
    if P is None:       # 0 + Q = Q
        return Q
    if Q is None:       # P + 0 = P
        return P
    x1, y1 = P
    x2, y2 = Q

    # Special case: P and -P cancel out to infinity (zero)
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    if P == Q:
        # Doubing: the line is the tangent at P
        #slope = (3*x1^2 + a) / (2*y1)
        s = (3 * x1 * x1 + a) * inverse_mod(2 * y1, p) % p
    else:
        #Two different points: slope of the line through them
        # slope = (y2 - y1) / (x2 - x1)
        s = (y2 - y1) * inverse_mod(x2 - x1, p) % p

    #Use the slope to fing the third intersection, then flip it
    x3 = (s * s - x1 - x2) % p
    y3 = (s * (x1 - x3) - y1) % p
    return (x3, y3)



# --- Test: double G, and check the results is still a valid curve point ---
G = (Gx, Gy)
two_G = point_add(G, G)
x, y = two_G
on_curve = (y * y) % p == (x**3 + 7) % p
print("Is 2*G on the curve?", on_curve)

# The order of G: how many times you can add F to itself before looping
# back to infinity. Another standard public constant for secp256k1
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141



def scalar_mult(k, P):
    """Compute k * P (adding P to itself k times) using double-and-add."""
    result = None       # start at the "zero" point (infinity)
    addend = P          # this holds P, then 2P, then 4P, then 8P...


    while k:
        if k & 1:                       # if the lowest bit of k is 1...
            result = point_add(result, addend)  # ...add the current piece
        addend = point_add(addend, addend)      # double the piece
        k >>= 1
    return result

# --- Test 1: 1*G should give back G itself ---
print("1*G == G?", scalar_mult(1, G) == G)

# --- Test 2: n*G should be the point at infinity (None) ---
# Adding G to itself exactly 'order' times loops all the way back to zero.
print("n*G is infinity?", scalar_mult(n, G) is None)



def keygen():
    """Generate a keypair: a random private key d, and its public key Q = d*G."""
    d = secrets.randbelow(n - 1) + 1    # a random secret in [1, n-1]
    Q = scalar_mult(d, G)               # the matching public key point
    return d, Q



# --- Test: make a keypair and look at it ---
d, Q = keygen()
print("Private key d:")
print(hex(d))
print("Public key Q:")
print("  x =", hex(Q[0]))
print("  y =", hex(Q[1]))

#Sanity check: the public key must be a valid point on the curve
print("Public key on curve?", (Q[1]**2) % p == (Q[0]**3 + 7) % p)

def hash_message(msg):
    """Turn a text message into a number by hashing it with SHA-256"""
    digest = hashlib.sha256(msg).digest()       # 32-byte hash
    return int.from_bytes(digest, "big")        # read those bytes as one big integer

def sign(d, msg, k=None):
    """Sign msg with private key d. If k is given, use it as the nonce
    (we'll use that later to deliberately reuse k). Returns (r, s)."""
    z = hash_message(msg)
    if k is None:
        k = secrets.randbelow(n - 1) + 1        # fresh random nonce

    R = scalar_mult(k, G)                       # the point k*G
    r = R[0] % n                                # r = x-coordinate of k*G
    s = inverse_mod(k, n) * (z + r * d) % n     # the signing equation
    return r, s



def verify(Q, msg, r, s):
    """Check that (r, s) is a valid signature on msg under public key Q."""
    if not (1 <= r < n and 1 <= s < n):
        return False
    z = hash_message(msg)
    w = inverse_mod(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    # Recompute the point; if the signature is valid, its x-coord equals r
    X = point_add(scalar_mult(u1, G), scalar_mult(u2, Q))
    return X is not None and X[0] % n == r


# --- Test: sign a message, then verify it both ways ---
d, Q = keygen()
msg = b"Pay Alice 10 dollars"

r, s = sign(d, msg)
print("Valid signature verifies?", verify(Q, msg, r, s))

# Now tamper: verify the SAME signature against a DIFFERENT message
print("Tampered message rejected?", verify(Q, b"Pay Alice 1000 dollars", r, s) == False)



# ============ THE ATTACK ============

# Victim makes a keypair
d, Q = keygen()
print("Victim's REAL private key:")
print(hex(d))

# The bug: the victim signs two differnet messages with the SAME nonce k
bad_k = secrets.randbelow(n - 1) + 1
msg1 = b"Pay Alice 10 dollars"
msg2 = b"Pay Bob 50 dollars"
r1, s1 = sign(d, msg1, k=bad_k)     # forcing the reused k
r2, s2 = sign(d, msg2, k=bad_k)

print("\nSame r in both signatures?", r1 == r2)     # the telltale sign

# --- Attacker only sees the public signatures (r, s) and the messages ---
z1 = hash_message(msg1)
z2 = hash_message(msg2)
r = r1

#Step 1: recover the secret nonce k
#   k = (z1 - z2) / (s1 - s2)   mod n
k_recovered = (z1 - z2) * inverse_mod(s1 - s2, n) % n

# Step 2: recover the private key d
#   d = (s1 * k - z1) / r       mod n
d_recovered = (s1 * k_recovered - z1) * inverse_mod(r, n) % n

print("\nAttacker's RECOVERED private key:")
print(hex(d_recovered))

print("\n>>> Recovered key matcher the real key?", d_recovered ==d)


# ============ THE FORGERY ============

# The attacker writes a message the victim NEVER agreed to,
# and signs it with the stolen key.
forged_msg = b"Pay Attacker 1000000 dollars"
forged_r, forged_s = sign(d_recovered, forged_msg)

# The crucial test: does it verify against the VICTIM'S public key?
print("Forged message:", forged_msg)
print("Does the victim's own public key accept this forgery?")
print(">>>", verify(Q, forged_msg, forged_r, forged_s))



# ============ EXTENSION: THE AUDITOR ============

# One victim will sign many messages. We'll hide a few reused nonces in the pile.
audit_d, audit_Q = keygen()

num_signatures = 100
reused_pool = [secrets.randbelow(n - 1) + 1 for _ in range(3)]  # 3 nonces that get reused

signatures = []     # everything an attacker could see, for each signature
for i in range(num_signatures):
    msg = f"Transaction number {i}".encode()
    if i < 6:
        # The first 6 draw from a pool of only 3 nonces -> each used twice (collisions!)
        k = reused_pool[i % 3]
        r, s = sign(audit_d, msg, k=k)
    else:
        r, s = sign(audit_d, msg)       # everyone else: a fresh random nonce
    signatures.append({"msg": msg, "r": r, "s": s})

print("Built", len(signatures), "signatures")
distinct_r = len(set(sig["r"] for sig in signatures))
print("Distinct r values:", distinct_r)


# --- Piece 2: scan for reused nonces and break every one ---

# Group the signatures by their r value: r -> list of signatures sharing it
groups = {}
for sig in signatures:
    groups.setdefault(sig["r"], []).append(sig)

print("\nScanning for reused nonces...\n")
recovered = []
for r, group in groups.items():
    if len(group) >= 2:                     # 2+ signatures with the same r = reuse
        sigA, sigB = group[0], group[1]     # grab two that collided 
        zA = hash_message(sigA["msg"])
        zB = hash_message(sigB["msg"])
        # the same two recovery lines as before
        k = (zA - zB) * inverse_mod(sigA["s"] - sigB["s"], n) % n
        d = (sigA["s"] * k - zA) * inverse_mod(r, n) % n
        recovered.append({"r": r, "d": d, "correct": d == audit_d})
        print("Found reused nonce -> recovered key correct?", d == audit_d)

print("\nTotal keys recovered:", len(recovered))

# Save the results as data for the report
with open("recovered_keys.csv", "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["r", "recovered_private_key", "matches_real_key"])
    for item in recovered:
        writer.writerow([hex(item["r"]), hex(item["d"]), item["correct"]])
print("Wrote results to recovered_keys.csv")
