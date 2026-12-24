"""Запуск: python tests.py"""
import os, io, sys, subprocess, tempfile, zlib, zipfile, time
from pathlib import Path
from struct import pack
from rc6crypt import encrypt, decrypt, digest, RC6

def check(ok):
    if not ok:
        raise RuntimeError("Ошибка проверки")

def png():
    def chunk(tag, data):
        return pack(">I", len(data))+tag+data+pack(">I", zlib.crc32(tag+data))
    header = pack(">IIBBBBB", 32,32,8,0,0,0,0)
    rows = b"".join(bytes([0])+bytes(range(i,i+32)) for i in range(32))
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",header)+chunk(b"IDAT",zlib.compress(rows))+chunk(b"IEND",b"")

def run():
    vectors = [("00"*16,"00"*16,"8fc3a53656b1f778c129df4e9848a41e"),
               ("0123456789abcdef0112233445566778","02132435465768798a9bacbdcedfe0f1","524e192f4715c6231f51f6367ea43f18")]
    for k,p,c in vectors:
        key, plain, expected = map(bytes.fromhex,(k,p,c))
        cipher = RC6(key)
        actual = cipher.encrypt_block(plain)
        check(actual == expected and cipher.decrypt_block(expected) == plain)
        print("RC6", actual.hex(), "OK")
    for name in ("Текст","Ключ"):
        counts = []
        for i in range(128):
            altered = bytearray(plain if name=="Текст" else key)
            altered[i//8] ^= 1 << (i%8)
            out = cipher.encrypt_block(altered) if name=="Текст" else RC6(altered).encrypt_block(plain)
            counts.append(sum(bin(x^y).count("1") for x,y in zip(actual,out)))
        print(name, "бит 0:",counts[0],"сумма:",sum(counts),"среднее:",sum(counts)/128)
    keys = bytes(range(32))
    text = "Зарипова Екатерина. Проверка RC6.\n".encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf,"w") as archive:
        archive.writestr(zipfile.ZipInfo("test.txt"),text)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name,data in [("test.txt",text),("gray.png",png()),("test.zip",buf.getvalue()),("empty",b""),("block",bytes(16))]:
            source = root/name
            source.write_bytes(data)
            enc = root/"file.rc6"
            enc.write_bytes(encrypt(keys,source.read_bytes()))
            restored = root/"restored"
            restored.write_bytes(decrypt(keys,enc.read_bytes()))
            copy = restored.read_bytes()
            check(data == copy and digest(data)==digest(copy))
            print(name,len(data),len(enc.read_bytes()),digest(data).hex(),"OK")
        for n in (1,7,8,15,17,31,32,33,255):
            check(decrypt(keys,encrypt(keys,bytes(n))) == bytes(n))
        src, dst, path = root/"bad.rc6",root/"out",root/"key"
        path.write_bytes(keys)
        original = encrypt(keys,text)
        altered = bytearray(original)
        altered[20] ^= 1
        src.write_bytes(altered)
        print("Изменён байт 20 (первый байт шифртекста)")
        result = subprocess.run([sys.executable,str(Path(__file__).with_name("rc6crypt.py")),"decrypt",str(src),str(dst),str(path)],capture_output=True,encoding="utf-8",env=dict(os.environ,PYTHONIOENCODING="utf-8"))
        print(result.stdout.strip())
        check(result.returncode == 2 and not dst.exists())
        print("Код завершения: 2. Выходной файл не создан.")
        for k, msg in [(bytes(32),original),(keys,original[:-1]),(keys,original[:-1]+bytes([original[-1]^1]))]:
            try:
                decrypt(k,msg)
            except ValueError:
                continue
            raise RuntimeError("Ожидался отказ")
    data = bytes(range(256))*256
    for op,func in [("encrypt",lambda:encrypt(keys,data)),("decrypt",lambda:decrypt(keys,encrypted))]:
        start = time.perf_counter()
        value = func()
        elapsed = time.perf_counter()-start
        if op=="encrypt":
            encrypted = value
        else:
            check(value == data)
        print(op,round(elapsed,3),"с",round(64/elapsed,1),"КиБ/с")

if __name__ == "__main__":
    run()
