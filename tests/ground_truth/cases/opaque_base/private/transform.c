#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned char result[EVP_MAX_MD_SIZE];
    unsigned int length = 0;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    if (!context) return 1;
    int ok = EVP_DigestInit_ex(context, EVP_sha256(), NULL)
        && EVP_DigestUpdate(context, argv[1], strlen(argv[1]))
        && EVP_DigestFinal_ex(context, result, &length);
    EVP_MD_CTX_free(context);
    if (!ok) return 1;
    for (unsigned int i = 0; i < length; i++) printf("%02x", result[i]);
    putchar('\n');
    return 0;
}
