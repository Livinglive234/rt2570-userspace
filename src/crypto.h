/* Self-contained crypto for WPA2-PSK/CCMP. Plain C, no OS crypto APIs,
 * so it builds the same on macOS, Linux and Windows 2000. */
#pragma once
#include <stdint.h>
#include <stddef.h>

void sha1(const uint8_t *msg, size_t len, uint8_t out[20]);
void hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[20]);
void pbkdf2_sha1(const char *pass, const uint8_t *salt, size_t slen, unsigned iters, uint8_t *out, size_t olen);
/* IEEE 802.11 PRF (HMAC-SHA1 based) */
void prf_sha1(const uint8_t *key, size_t klen, const char *label,
              const uint8_t *data, size_t dlen, uint8_t *out, size_t olen);

typedef struct { uint8_t rk[176]; } aes128;
void aes128_init(aes128 *c, const uint8_t key[16]);
void aes128_encrypt(const aes128 *c, const uint8_t in[16], uint8_t out[16]);
void aes128_decrypt(const aes128 *c, const uint8_t in[16], uint8_t out[16]);

/* RFC 3394 AES key unwrap. in has n+8 bytes; out gets n bytes. Returns 0 if IV checks out. */
/* 1 if the n bytes at a and b are equal; time doesn't depend on where they differ. */
/* Fill b with n bytes from the operating system's RNG. Exits the program if it can't:
 * nonces and keys must never come from anything weaker. */
void os_random(uint8_t *b, size_t n);
int ct_equal(const void *a, const void *b, size_t n);
int aes_unwrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out);

/* RFC 3394 AES key wrap: inlen a multiple of 8, >= 16; out gets inlen+8 bytes. */
void aes_wrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out);

/* CCMP (802.11 AES-CCM, M=8, L=2). nonce is 13 bytes. Returns 0 if MIC verifies. */
int ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13], const uint8_t *aad, size_t alen,
                const uint8_t *ct, size_t clen, const uint8_t mic[8], uint8_t *pt);
void ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13], const uint8_t *aad, size_t alen,
                 const uint8_t *pt, size_t plen, uint8_t *ct, uint8_t mic[8]);
