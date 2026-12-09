"""Explicit algorithm identifiers and common source-level spellings."""
import re

CLASSICAL="Quantum-vulnerable"
PARAMETERS="Review parameters"
PQC="PQC family"
LEGACY="Legacy"
REVIEW="Review construction"
CATALOG={}
ALIASES={}
def add(status, names):
    for name in names.split():
        CATALOG[name]=status
        for alias in (name,name.replace("-","_"),name.replace("-","")):
            ALIASES[alias.upper()]=name

add(CLASSICAL,"RSA RSA-OAEP RSA-PSS DSA DH ECDH ECDHE ECDSA EdDSA Ed25519 Ed448 X25519 X448 SECP256K1 SECP256R1 SECP384R1 SECP521R1 SM2 ElGamal")
for family in ("RS","PS","ES"):
    add(CLASSICAL," ".join(family+str(n) for n in (256,384,512)))
for family in ("AES","ARIA","CAMELLIA"):
    add(PARAMETERS,family)
    for bits in (128,192,256):
        base=f"{family}-{bits}"; add(PARAMETERS,base)
        for mode in ("GCM","CBC","CTR","ECB","CFB","OFB","CCM"):
            add(REVIEW if mode=="ECB" else PARAMETERS,f"{base}-{mode}")
add(PARAMETERS,"AES-GCM AES-CBC AES-CTR AES-CCM AES-XTS AES-SIV AES-GCM-SIV ChaCha20 ChaCha20-Poly1305 XChaCha20 XChaCha20-Poly1305 Poly1305 Salsa20 Twofish Serpent SM4 SM4-CBC SM4-GCM SM4-CTR")
add(PARAMETERS,"SHA-224 SHA-256 SHA-384 SHA-512 SHA-512-224 SHA-512-256 SHA3-224 SHA3-256 SHA3-384 SHA3-512 SHAKE-128 SHAKE-256 BLAKE2B BLAKE2B-512 BLAKE2S BLAKE2S-256 BLAKE3 SM3 STREEBOG-256 STREEBOG-512")
add(REVIEW,"HKDF HMAC HMAC-SHA256 HMAC-SHA384 HMAC-SHA512 PBKDF2 Argon2 Argon2id Argon2i Argon2d scrypt bcrypt KMAC128 KMAC256 RIPEMD-160")
add(LEGACY,"DES 3DES TDEA RC2 RC4 MD2 MD4 MD5 SHA-1 Blowfish")
add(PQC,"ML-KEM ML-KEM-512 ML-KEM-768 ML-KEM-1024 ML-DSA ML-DSA-44 ML-DSA-65 ML-DSA-87 SLH-DSA")
add(PARAMETERS,"AES-128-KW AES-192-KW AES-256-KW AES-128-GCM-SIV AES-256-GCM-SIV AES-256-XTS AES-256-CTS AES-128-CTS AES-256-HCTR2 SM4-XTS SM4-CTS Adiantum")
for hashname in ("SHA2","SHAKE"):
    for size in ("128","192","256"):
        for speed in ("s","f"): add(PQC,f"SLH-DSA-{hashname}-{size}{speed}")
add(REVIEW,"Kyber512 Kyber768 Kyber1024 Dilithium2 Dilithium3 Dilithium5 Falcon-512 Falcon-1024 SPHINCS+ Classic-McEliece HQC FrodoKEM")
for bits in (256,384,512):
    ALIASES[f"SHA{bits}WITHRSA"]="RSA"
    ALIASES[f"SHA{bits}WITHECDSA"]="ECDSA"
for source,target in {"prime256v1":"SECP256R1","curve25519":"X25519","rijndael":"AES","des-ede3":"3DES","DESede":"3DES","ripemd160":"RIPEMD-160","ripe_md_160":"RIPEMD-160","chacha20poly1305":"ChaCha20-Poly1305","aesgcm":"AES-GCM"}.items():
    ALIASES[source.upper()]=target
add(REVIEW,"MLKEM768-X25519 HKDF-SHA256")
OIDS={
    "1.2.840.113549.1.1.1":"RSA","1.2.840.113549.1.1.10":"RSA-PSS",
    "1.3.101.110":"X25519","1.3.101.111":"X448","1.3.101.112":"Ed25519","1.3.101.113":"Ed448",
    "2.16.840.1.101.3.4.1.46":"AES-256-GCM","2.16.840.1.101.3.4.2.1":"SHA-256",
    "2.16.840.1.101.3.4.4.1":"ML-KEM-512","2.16.840.1.101.3.4.4.2":"ML-KEM-768","2.16.840.1.101.3.4.4.3":"ML-KEM-1024",
}
ALIASES.update(OIDS)
for bits in (224,256):
    ALIASES[f"SHA-512/{bits}"]=f"SHA-512-{bits}"
TOKENS=re.compile(r"(?<![A-Za-z0-9])(?:"+"|".join(re.escape(a) for a in sorted((a for a in ALIASES if a not in OIDS),key=len,reverse=True))+r")(?![A-Za-z0-9])|(?<![.\w])(?:"+"|".join(re.escape(oid) for oid in OIDS)+r")(?![.\w])",re.I)
