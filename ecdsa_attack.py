import secrets
import hashlib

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