from rc6 import RC6
from modes import xor

def digest(data):
    h = bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a")
    size = (8 * len(data)).to_bytes(8, "big")
    data += b"\x80" + bytes((7-len(data)) % 16) + size
    for i in range(0, len(data), 16):
        key = data[i:i+16]
        h = xor(RC6(key).encrypt_block(h), h)
    return h

def mac(key, data):
    inner = digest(xor(key, b"\x36"*16) + data)
    return digest(xor(key, b"\x5c"*16) + inner)
