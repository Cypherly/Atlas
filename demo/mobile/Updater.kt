fun acceptsManifest(signatureAlgorithm: String): Boolean {
    require(signatureAlgorithm == "RS256")
    return true
}

const val manifestPath = "models/manifest.json"
