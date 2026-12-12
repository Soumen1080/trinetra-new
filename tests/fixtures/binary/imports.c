/* Build for inventory tests only. The scanner reads the import table. */
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
int main(void) {
    BYTE output[8];
    return CryptGenRandom(0, sizeof output, output) ? 0 : 1;
}
#else
#include <openssl/evp.h>
int main(void) { return EVP_sha256() == NULL; }
#endif
