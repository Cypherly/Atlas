import tempfile
from pathlib import Path
from atlas import scan
def check():
    cases={
        "sign.ts":("const cipher = createCipheriv(process.env.TRANSPORT_CIPHER, key, iv);",{"Unresolved"}),
        "suite.rs":("let group = \"ML-KEM-768\";",{"ML-KEM-768"}),
        "Sign.java":('String algorithm = "SLH-DSA-SHA2-128s";',{"SLH-DSA-SHA2-128s"}),
        "derive.cs":('var name = "Argon2id";',{"Argon2id"}),
        "legacy.rb":('digest = "MD4"',{"MD4"}),
        "mixed.yaml":("option: X25519\nfallback: ML-DSA-65",{"X25519","ML-DSA-65"}),
        "ordinary.js":("const myrsaCounter = 5; // RSA is only in a comment",set()),
        "comments.py":("# use ML-KEM-768 later",set()),
        "inline.py":("answer = 42 # ML-DSA-65",set()),
        "block.java":("/* note\n RSA SHA256\n */",set()),
        "signature.java":('Signature.getInstance("SHA256withRSA");',{"RSA"}),
        "clean.go":("package main\n// RSA pending",set())}
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        for file,(content,_) in cases.items(): (folder/file).write_text(content)
        (folder/"opaque.bin").write_bytes(b"RSA")
        (folder/"linked.ts").symlink_to(folder/"sign.ts")
        inv=scan(tmp)
        for file,(_,wanted) in cases.items():
            actual={f["algorithm"] for f in inv["findings"] if f["path"]==file}
            assert actual==wanted,(file,actual,wanted)
        assert {x["path"] for x in inv["gaps"]}=={"opaque.bin","linked.ts"}
    print("12 source cases and 2 coverage exclusions passed")
if __name__=="__main__":check()
