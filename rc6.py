"""RC6-32/20/16. Single-block operations."""
from struct import pack, unpack

MASK = 0xffffffff

def rotl(x, n):
    x &= MASK
    n &= 31
    return ((x << n) | (x >> (32-n))) & MASK

def f(x):
    return rotl(x * (2*x + 1), 5)

def key_schedule(key):
    if len(key) != 16:
        raise ValueError("Нужен ключ длиной 16 байт")
    L = list(unpack("<4I", key))
    S = [(0xb7e15163 + i*0x9e3779b9) & MASK for i in range(44)]
    a = b = 0
    for k in range(132):
        i, j = k % 44, k % 4
        a = S[i] = rotl(S[i] + a + b, 3)
        b = L[j] = rotl(L[j] + a + b, a + b)
    return S

class RC6:
    def __init__(self, key):
        self.S = key_schedule(key)

    def encrypt_block(self, block):
        S = self.S
        A, B, C, D = unpack("<4I", block)
        B, D = (B+S[0]) & MASK, (D+S[1]) & MASK
        for i in range(1, 21):
            t, u = f(B), f(D)
            A = (rotl(A ^ t, u) + S[2*i]) & MASK
            C = (rotl(C ^ u, t) + S[2*i+1]) & MASK
            A, B, C, D = B, C, D, A
        return pack("<4I", (A+S[42]) & MASK, B, (C+S[43]) & MASK, D)

    def decrypt_block(self, block):
        S = self.S
        A, B, C, D = unpack("<4I", block)
        A, C = (A-S[42]) & MASK, (C-S[43]) & MASK
        for i in range(20, 0, -1):
            A, B, C, D = D, A, B, C
            t, u = f(B), f(D)
            C = rotl(C - S[2*i+1], -t) ^ u
            A = rotl(A - S[2*i], -u) ^ t
        return pack("<4I", A, (B-S[0]) & MASK, C, (D-S[1]) & MASK)
