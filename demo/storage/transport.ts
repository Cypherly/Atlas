export function openTransport(config, crypto, key, iv) {
  const algorithm = config.transportCipher;
  return crypto.createCipheriv(algorithm, key, iv);
}
