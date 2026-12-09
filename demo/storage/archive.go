package archive
import "crypto/aes"
func validKey(key []byte) bool {
    _, err := aes.NewCipher(key)
    return err == nil
}
