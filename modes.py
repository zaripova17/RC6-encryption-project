def xor(x, y):
    if len(x) != len(y):
        raise ValueError("Длины не совпадают")
    return bytes(a ^ b for a, b in zip(x, y))

def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n

def unpad(data):
    n = data[-1] if data else 0
    if not 1 <= n <= 16 or data[-n:] != bytes([n])*n:
        raise ValueError("Ошибка дополнения")
    return data[:-n]

def cbc(cipher, iv, data, decrypt=False):
    if len(iv) != 16:
        raise ValueError("Ошибка длины IV")
    if not decrypt:
        data = pad(data)
    if not data or len(data) % 16:
        raise ValueError("Ошибка длины данных")
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        if decrypt:
            out.extend(xor(cipher.decrypt_block(block), prev))
            prev = block
        else:
            prev = cipher.encrypt_block(xor(block, prev))
            out.extend(prev)
    result = bytes(out)
    return unpad(result) if decrypt else result
