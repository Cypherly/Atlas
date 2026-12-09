"""Run labeled source-line checks against installed upstream files; no code execution."""
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from atlas import scan

CASES = {
    "/usr/include/openssl/evp.h": {
        "EVP_sha3_256(void)": "SHA3-256", "EVP_blake2b512(void)": "BLAKE2B-512",
        "EVP_aes_256_gcm(void)": "AES-256-GCM", "EVP_chacha20_poly1305(void)": "CHACHA20-POLY1305",
        "EVP_aria_256_gcm(void)": "ARIA-256-GCM", "EVP_camellia_128_cbc(void)": "CAMELLIA-128-CBC",
        "EVP_sm3(void)": "SM3", "EVP_sm4_cbc(void)": "SM4-CBC"},
    "/usr/include/linux/hash_info.h": {
        "HASH_ALGO_SHA224,": "SHA-224", "HASH_ALGO_SHA3_384,": "SHA3-384",
        "HASH_ALGO_STREEBOG_512,": "STREEBOG-512", "HASH_ALGO_MD4,": "MD4"},
    "/usr/lib/go/src/crypto/tls/cipher_suites.go": {
        "block, _ := aes.NewCipher(key)": "AES", "return hmac.New(sha256.New, key)": "SHA-256",
        "aead, err := chacha20poly1305.New(key)": "ChaCha20-Poly1305"},
    "/usr/include/linux/fscrypt.h": {
        "#define FSCRYPT_MODE_AES_256_XTS": "AES-256-XTS", "#define FSCRYPT_MODE_AES_128_CBC": "AES-128-CBC",
        "#define FSCRYPT_MODE_ADIANTUM": "Adiantum"},
    "/usr/lib/python3.12/uuid.py": {"digest = md5(": "MD5", "hash = sha1(": "SHA-1"}
}
def run():
    results=[]
    with tempfile.TemporaryDirectory() as directory:
        for source in CASES: shutil.copy(source,directory)
        inventory=scan(directory)
        for source,cases in CASES.items():
            path=Path(source)
            lines=path.read_text().splitlines()
            for marker,expected in cases.items():
                line=next(i for i,s in enumerate(lines,1) if marker in s)
                observed=[f["algorithm"] for f in inventory["findings"] if f["path"]==path.name and f["line"]==line]
                results.append(dict(source=source,line=line,expected=expected,observed=observed,correct=expected.casefold() in {v.casefold() for v in observed}))
    return {"sources":{s:hashlib.sha256(Path(s).read_bytes()).hexdigest() for s in CASES},"correct":sum(r["correct"] for r in results),"total":len(results),"cases":results}
if __name__=="__main__": print(json.dumps(run(),indent=2))
