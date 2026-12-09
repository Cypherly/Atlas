"""Curated family definitions and separately attributable assessment rules."""
import re
from catalogue import CATALOG

def rfc(number):
    return f"https://www.rfc-editor.org/rfc/rfc{number}.html"

def fips(number):
    return f"https://doi.org/10.6028/NIST.FIPS.{number}"

FAQ="https://csrc.nist.gov/projects/post-quantum-cryptography/faqs"
REGISTER="https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration"
RULES={
    "Quantum-vulnerable":"Public-key family based on factoring or discrete logarithms. Determine which operation and trust boundary use it.",
    "PQC family":"Name belongs to a standardized post-quantum family. Confirm implementation, parameter set and deployment.",
    "Legacy":"Legacy primitive. Review the relevant security property and the specific use.",
    "Review parameters":"Inspect key or digest size, mode, construction and effective configuration.",
    "Review construction":"Inspect the scheme, parameters, implementation version and purpose before assigning a migration verdict."
}
# The first matching expression identifies the primitive or family specification.
FAMILIES=[
    (r"(RS|PS|ES)\d+",rfc(7518)),(r"RSA.*",rfc(8017)),(r"(EdDSA|Ed25519|Ed448)",rfc(8032)),
    (r"X(25519|448)",rfc(7748)),(r"SECP.*","https://www.secg.org/sec2-v2.pdf"),
    (r"ECDH.*",rfc(6090)),(r"(DH|DSA|ECDSA)", "https://doi.org/10.6028/NIST.SP.800-56Ar3"),
    (r"SM2",rfc(8998)),(r"ElGamal","https://doi.org/10.1109/TIT.1985.1057074"),
    (r"MLKEM768-X25519","https://age-encryption.org/v1"),(r"HKDF-SHA256",rfc(5869)),
    (r"ML-KEM.*",fips(203)),(r"ML-DSA.*",fips(204)),(r"SLH-DSA.*",fips(205)),
    (r"AES.*",fips(197)),(r"ARIA.*",rfc(5794)),(r"CAMELLIA.*",rfc(3713)),
    (r"(XChaCha20.*)","https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/"),
    (r"(ChaCha20.*|Poly1305)",rfc(8439)),(r"Salsa20","https://cr.yp.to/snuffle.html"),
    (r"Twofish","https://www.schneier.com/academic/twofish/"),(r"Serpent","https://www.cl.cam.ac.uk/~rja14/serpent.html"),
    (r"SM[34].*",rfc(8998)),(r"(SHA3-.*|SHAKE-.*)",fips(202)),(r"SHA-.*",fips("180-4")),
    (r"BLAKE2.*",rfc(7693)),(r"BLAKE3","https://github.com/BLAKE3-team/BLAKE3-specs"),
    (r"STREEBOG.*",rfc(6986)),(r"HKDF",rfc(5869)),(r"HMAC.*",rfc(2104)),(r"PBKDF2",rfc(8018)),
    (r"Argon2.*",rfc(9106)),(r"scrypt",rfc(7914)),(r"bcrypt","https://www.usenix.org/legacy/events/usenix99/provos/provos.pdf"),
    (r"KMAC.*","https://doi.org/10.6028/NIST.SP.800-185"),(r"RIPEMD.*","https://homes.esat.kuleuven.be/~bosselae/ripemd160.html"),
    (r"(DES|3DES|TDEA)","https://doi.org/10.6028/NIST.SP.800-67r2"),(r"RC2",rfc(2268)),(r"RC4",rfc(6229)),
    (r"MD2",rfc(1319)),(r"MD4",rfc(1320)),(r"MD5",rfc(1321)),
    (r"Blowfish","https://www.schneier.com/academic/blowfish/"),(r"Adiantum","https://eprint.iacr.org/2018/720"),
    (r"Kyber.*","https://pq-crystals.org/kyber/"),(r"Dilithium.*","https://pq-crystals.org/dilithium/"),
    (r"Falcon.*","https://falcon-sign.info/"),(r"SPHINCS.*","https://sphincs.org/"),
    (r"Classic-McEliece","https://classic.mceliece.org/"),(r"HQC","https://pqc-hqc.org/"),(r"FrodoKEM","https://frodokem.org/")
]
ASSESSMENTS={"MD5":rfc(6151),"SHA-1":rfc(6194),"MD4":rfc(6150),"MD2":rfc(6149),"RC4":rfc(7465)}
def reference(name):
    if name not in CATALOG: return {}
    definition=next(url for pattern,url in FAMILIES if re.fullmatch(pattern,name))
    if name in {"DSA","ECDSA"}: definition=fips("186-5")
    status=CATALOG[name]
    if name in ASSESSMENTS:
        basis=ASSESSMENTS[name]; label="Security considerations"
    elif status=="PQC family":
        basis=REGISTER; label="NIST registration"
    elif status=="Quantum-vulnerable":
        basis=FAQ; label="Quantum migration context"
    else:
        basis="/assessment/"+status.replace(" ","%20"); label="Atlas review rule"
    return {"definition":definition,"assessment":basis,"assessmentLabel":label,"rule":RULES[status]}
