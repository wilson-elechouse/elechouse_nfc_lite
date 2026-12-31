"""Reproduce the synthetic known-answer frames in tests/DnaVectors. Requires pycryptodome."""
from Crypto.Cipher import AES

cipher = AES.new(bytes(range(16)), AES.MODE_ECB)
nonce = bytes(range(10))
low = bytes.fromhex("aabbccdd")
high = bytes.fromhex("001122334455")
for prefix in ["96c5", "da83"]:
    block = bytes.fromhex(prefix) + low + nonce
    result = cipher.encrypt(block)[::-1]
    if prefix == "da83":
        result = high[::-1] + result
    print(prefix, result.hex())
print("MAM2", cipher.decrypt(bytes.fromhex("da80") + nonce[6:] + high + low)[::-1].hex())
