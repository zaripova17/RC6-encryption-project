"""Учебная программа. Используйте только копии тестовых данных."""
import argparse
import os
from pathlib import Path
from secrets import compare_digest
from rc6 import RC6
from modes import cbc
from dm_hash import digest, mac

def encrypt(key, data):
    iv = os.urandom(16)
    text = cbc(RC6(key[:16]), iv, data)
    body = b"RC61" + iv + text
    return body + mac(key[16:], body)

def decrypt(key, data):
    if len(data) < 52 or len(data) % 16 != 4:
        raise ValueError("Неверная длина контейнера")
    body, tag = data[:-16], data[-16:]
    if not compare_digest(mac(key[16:], body), tag):
        raise ValueError("HMAC не совпал. Файл изменён или ключ неверен.")
    if body[:4] != b"RC61":
        raise ValueError("Неизвестный формат")
    return cbc(RC6(key[:16]), body[4:20], body[20:], True)

def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen").add_argument("key", type=Path)
    sub.add_parser("hash").add_argument("src", type=Path)
    for op in ("encrypt", "decrypt"):
        s = sub.add_parser(op)
        for name in ("src", "dst", "key"):
            s.add_argument(name, type=Path)
    a = p.parse_args()
    if a.cmd == "hash":
        print(digest(a.src.read_bytes()).hex())
        return
    if a.cmd == "keygen":
        with os.fdopen(os.open(a.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
            file.write(os.urandom(32))
        return
    key = a.key.read_bytes()
    if len(key) != 32:
        raise ValueError("Ожидаются два ключа по 16 байт")
    func = encrypt if a.cmd == "encrypt" else decrypt
    result = func(key, a.src.read_bytes())
    with a.dst.open("xb") as file:
        file.write(result)
    print("Готово:", a.dst)

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print("Ошибка:", error)
        raise SystemExit(2)
