#include <openssl/evp.h>

const EVP_CIPHER *configured_cipher() {
    return EVP_aes_256_gcm();
}
