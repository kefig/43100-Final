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