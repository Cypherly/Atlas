def sign_manifest(jwt, manifest, private_key):
    return jwt.encode(manifest, private_key, algorithm="RS256")
