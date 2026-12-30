#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#endif

/* ---------------- SHA-1 ---------------- */
#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; size_t n; } sha1_ctx;

static void sha1_block(sha1_ctx *c, const uint8_t *p) {
    uint32_t w[80], a, b, d, e, f, k, t, cc;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i]<<24 | p[4*i+1]<<16 | p[4*i+2]<<8 | p[4*i+3];
    for (int i = 16; i < 80; i++) w[i] = ROL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
    for (int i = 0; i < 80; i++) {
        if (i < 20)      { f = (b & cc) | (~b & d);           k = 0x5a827999; }
        else if (i < 40) { f = b ^ cc ^ d;                    k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdc; }
        else             { f = b ^ cc ^ d;                    k = 0xca62c1d6; }
        t = ROL(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = ROL(b, 30); b = a; a = t;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}
static void sha1_init(sha1_ctx *c) {
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe; c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
    c->len = 0; c->n = 0;
}
static void sha1_update(sha1_ctx *c, const uint8_t *p, size_t len) {
    c->len += len;
    while (len) {
        size_t k = 64 - c->n; if (k > len) k = len;
        memcpy(c->buf + c->n, p, k); c->n += k; p += k; len -= k;
        if (c->n == 64) { sha1_block(c, c->buf); c->n = 0; }
    }
}
static void sha1_final(sha1_ctx *c, uint8_t out[20]) {
    uint64_t bits = c->len * 8; uint8_t pad = 0x80, z = 0, lb[8];
    sha1_update(c, &pad, 1);
    while (c->n != 56) sha1_update(c, &z, 1);
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8*i));
    sha1_update(c, lb, 8);
    for (int i = 0; i < 5; i++) { out[4*i] = c->h[i]>>24; out[4*i+1] = c->h[i]>>16; out[4*i+2] = c->h[i]>>8; out[4*i+3] = (uint8_t)c->h[i]; }
}
void sha1(const uint8_t *m, size_t len, uint8_t out[20]) { sha1_ctx c; sha1_init(&c); sha1_update(&c, m, len); sha1_final(&c, out); }

/* HMAC with precomputed pads, so PBKDF2's 8192 HMACs stay quick */
typedef struct { sha1_ctx in, out; } hmac_ctx;
static void hmac_setkey(hmac_ctx *h, const uint8_t *key, size_t klen) {
    uint8_t k[64] = {0}, pad[64];
    if (klen > 64) sha1(key, klen, k); else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha1_init(&h->in); sha1_update(&h->in, pad, 64);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha1_init(&h->out); sha1_update(&h->out, pad, 64);
}
static void hmac_run(const hmac_ctx *h, const uint8_t *m, size_t len, uint8_t out[20]) {
    sha1_ctx c = h->in; uint8_t ih[20];
    sha1_update(&c, m, len); sha1_final(&c, ih);
    c = h->out; sha1_update(&c, ih, 20); sha1_final(&c, out);
}
void hmac_sha1(const uint8_t *key, size_t klen, const uint8_t *m, size_t mlen, uint8_t out[20]) {
    hmac_ctx h; hmac_setkey(&h, key, klen); hmac_run(&h, m, mlen, out);
}

void pbkdf2_sha1(const char *pass, const uint8_t *salt, size_t slen, unsigned iters, uint8_t *out, size_t olen) {
    hmac_ctx h; hmac_setkey(&h, (const uint8_t *)pass, strlen(pass));
    uint8_t s[64 + 4], u[20], t[20];
    for (uint32_t blk = 1; olen; blk++) {
        memcpy(s, salt, slen);
        s[slen] = blk >> 24; s[slen+1] = blk >> 16; s[slen+2] = blk >> 8; s[slen+3] = (uint8_t)blk;
        hmac_run(&h, s, slen + 4, u); memcpy(t, u, 20);
        for (unsigned i = 1; i < iters; i++) { hmac_run(&h, u, 20, u); for (int j = 0; j < 20; j++) t[j] ^= u[j]; }
        size_t k = olen < 20 ? olen : 20;
        memcpy(out, t, k); out += k; olen -= k;
    }
}

void prf_sha1(const uint8_t *key, size_t klen, const char *label,
              const uint8_t *data, size_t dlen, uint8_t *out, size_t olen) {
    uint8_t buf[256], h[20]; size_t ll = strlen(label);
    memcpy(buf, label, ll + 1);              /* label + 0x00 */
    memcpy(buf + ll + 1, data, dlen);
    size_t n = ll + 1 + dlen;
    for (uint8_t i = 0; olen; i++) {
        buf[n] = i;
        hmac_sha1(key, klen, buf, n + 1, h);
        size_t k = olen < 20 ? olen : 20;
        memcpy(out, h, k); out += k; olen -= k;
    }
}

/* ---------------- AES-128 ---------------- */
static uint8_t sbox[256], isbox[256]; static int aes_ready;
static uint8_t rotl8(uint8_t x, int s) { return (uint8_t)((x << s) | (x >> (8 - s))); }
static void aes_tables(void) {
    uint8_t p = 1, q = 1;
    do {
        p = p ^ (uint8_t)(p << 1) ^ (p & 0x80 ? 0x1b : 0);
        q ^= q << 1; q ^= q << 2; q ^= q << 4; if (q & 0x80) q ^= 0x09;
        sbox[p] = q ^ rotl8(q,1) ^ rotl8(q,2) ^ rotl8(q,3) ^ rotl8(q,4) ^ 0x63;
    } while (p != 1);
    sbox[0] = 0x63;
    for (int i = 0; i < 256; i++) isbox[sbox[i]] = (uint8_t)i;
    aes_ready = 1;
}
static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ (x & 0x80 ? 0x1b : 0)); }
static uint8_t gmul(uint8_t a, uint8_t b) { uint8_t r = 0; while (b) { if (b & 1) r ^= a; a = xt(a); b >>= 1; } return r; }

void aes128_init(aes128 *c, const uint8_t key[16]) {
    if (!aes_ready) aes_tables();
    uint8_t rc = 1;
    memcpy(c->rk, key, 16);
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4]; memcpy(t, c->rk + i - 4, 4);
        if (i % 16 == 0) {
            uint8_t u = t[0];
            t[0] = sbox[t[1]] ^ rc; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[u];
            rc = xt(rc);
        }
        for (int j = 0; j < 4; j++) c->rk[i+j] = c->rk[i-16+j] ^ t[j];
    }
}
void aes128_encrypt(const aes128 *c, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ c->rk[i];
    for (int r = 1; r <= 10; r++) {
        for (int i = 0; i < 16; i++) t[i] = sbox[s[(i + 4*(i%4)) % 16]];   /* SubBytes+ShiftRows */
        if (r < 10)
            for (int col = 0; col < 4; col++) {
                uint8_t *a = t + 4*col, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                a[0] = xt(a0) ^ xt(a1) ^ a1 ^ a2 ^ a3;
                a[1] = a0 ^ xt(a1) ^ xt(a2) ^ a2 ^ a3;
                a[2] = a0 ^ a1 ^ xt(a2) ^ xt(a3) ^ a3;
                a[3] = xt(a0) ^ a0 ^ a1 ^ a2 ^ xt(a3);
            }
        for (int i = 0; i < 16; i++) s[i] = t[i] ^ c->rk[16*r + i];
    }
    memcpy(out, s, 16);
}
void aes128_decrypt(const aes128 *c, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ c->rk[160 + i];
    for (int r = 9; r >= 0; r--) {
        for (int i = 0; i < 16; i++) t[(i + 4*(i%4)) % 16] = isbox[s[i]];  /* InvShiftRows+InvSubBytes */
        for (int i = 0; i < 16; i++) t[i] ^= c->rk[16*r + i];
        if (r > 0)
            for (int col = 0; col < 4; col++) {
                uint8_t *a = t + 4*col, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                a[0] = gmul(a0,14) ^ gmul(a1,11) ^ gmul(a2,13) ^ gmul(a3,9);
                a[1] = gmul(a0,9)  ^ gmul(a1,14) ^ gmul(a2,11) ^ gmul(a3,13);
                a[2] = gmul(a0,13) ^ gmul(a1,9)  ^ gmul(a2,14) ^ gmul(a3,11);
                a[3] = gmul(a0,11) ^ gmul(a1,13) ^ gmul(a2,9)  ^ gmul(a3,14);
            }
        memcpy(s, t, 16);
    }
    memcpy(out, s, 16);
}

int aes_unwrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out) {
    if (inlen < 24 || inlen % 8) return -1;
    size_t n = inlen / 8 - 1;
    aes128 c; aes128_init(&c, kek);
    uint8_t a[8], b[16];
    memcpy(a, in, 8); memcpy(out, in + 8, n * 8);
    for (int j = 5; j >= 0; j--)
        for (size_t i = n; i >= 1; i--) {
            uint64_t t = (uint64_t)n * j + i;
            memcpy(b, a, 8);
            for (int k = 0; k < 8; k++) b[7-k] ^= (uint8_t)(t >> (8*k));
            memcpy(b + 8, out + (i-1)*8, 8);
            aes128_decrypt(&c, b, b);
            memcpy(a, b, 8); memcpy(out + (i-1)*8, b + 8, 8);
        }
    for (int k = 0; k < 8; k++) if (a[k] != 0xa6) return -1;
    return 0;
}

/* RFC 3394 AES key wrap. in has n bytes (multiple of 8, >= 16); out gets n+8 bytes. */
void aes_wrap(const uint8_t kek[16], const uint8_t *in, size_t inlen, uint8_t *out) {
    size_t n = inlen / 8;
    aes128 c; aes128_init(&c, kek);
    uint8_t a[8], b[16];
    memset(a, 0xa6, 8); memcpy(out + 8, in, inlen);
    for (int j = 0; j <= 5; j++)
        for (size_t i = 1; i <= n; i++) {
            memcpy(b, a, 8); memcpy(b + 8, out + i * 8, 8);
            aes128_encrypt(&c, b, b);
            uint64_t t = (uint64_t)n * j + i;
            memcpy(a, b, 8);
            for (int k = 0; k < 8; k++) a[7-k] ^= (uint8_t)(t >> (8*k));
            memcpy(out + i * 8, b + 8, 8);
        }
    memcpy(out, a, 8);
}

/* ---------------- CCM (M=8, L=2) ---------------- */
static void ccm_mac(const aes128 *c, const uint8_t nonce[13], const uint8_t *aad, size_t alen,
                    const uint8_t *pt, size_t plen, uint8_t tag[16]) {
    uint8_t x[16], b[16];
    b[0] = 0x40 | ((8-2)/2) << 3 | (2-1);           /* Adata, M=8, L=2 */
    memcpy(b + 1, nonce, 13); b[14] = (uint8_t)(plen >> 8); b[15] = (uint8_t)plen;
    aes128_encrypt(c, b, x);
    /* AAD: 2-byte length prefix then data, zero-padded to 16 */
    uint8_t ab[64] = {0}; size_t an = 0;
    ab[an++] = (uint8_t)(alen >> 8); ab[an++] = (uint8_t)alen;
    memcpy(ab + an, aad, alen); an += alen;
    for (size_t i = 0; i < an; i += 16) { for (int k = 0; k < 16; k++) x[k] ^= ab[i+k]; aes128_encrypt(c, x, x); }
    for (size_t i = 0; i < plen; i += 16) {
        size_t k = plen - i < 16 ? plen - i : 16;
        for (size_t j = 0; j < k; j++) x[j] ^= pt[i+j];
        aes128_encrypt(c, x, x);
    }
    memcpy(tag, x, 16);
}
static void ccm_ctr(const aes128 *c, const uint8_t nonce[13], uint16_t i, uint8_t out[16]) {
    uint8_t a[16]; a[0] = 2 - 1; memcpy(a + 1, nonce, 13); a[14] = (uint8_t)(i >> 8); a[15] = (uint8_t)i;
    aes128_encrypt(c, a, out);
}
static void ccm_crypt(const aes128 *c, const uint8_t nonce[13], const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t s[16];
    for (size_t i = 0; i < len; i += 16) {
        ccm_ctr(c, nonce, (uint16_t)(i / 16 + 1), s);
        size_t k = len - i < 16 ? len - i : 16;
        for (size_t j = 0; j < k; j++) out[i+j] = in[i+j] ^ s[j];
    }
}
void ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13], const uint8_t *aad, size_t alen,
                 const uint8_t *pt, size_t plen, uint8_t *ct, uint8_t mic[8]) {
    aes128 c; aes128_init(&c, key); uint8_t tag[16], s0[16];
    ccm_mac(&c, nonce, aad, alen, pt, plen, tag);
    ccm_crypt(&c, nonce, pt, plen, ct);
    ccm_ctr(&c, nonce, 0, s0);
    for (int i = 0; i < 8; i++) mic[i] = tag[i] ^ s0[i];
}
int ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13], const uint8_t *aad, size_t alen,
                const uint8_t *ct, size_t clen, const uint8_t mic[8], uint8_t *pt) {
    aes128 c; aes128_init(&c, key); uint8_t tag[16], s0[16], diff = 0;
    ccm_crypt(&c, nonce, ct, clen, pt);
    ccm_mac(&c, nonce, aad, alen, pt, clen, tag);
    ccm_ctr(&c, nonce, 0, s0);
    for (int i = 0; i < 8; i++) diff |= (uint8_t)(mic[i] ^ tag[i] ^ s0[i]);
    return diff ? -1 : 0;
}

int ct_equal(const void *a, const void *b, size_t n) {
    const volatile uint8_t *x = a, *y = b; uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= x[i] ^ y[i];
    return d == 0;
}

void os_random(uint8_t *b, size_t n) {
#ifdef _WIN32
    HCRYPTPROV p;
    if (CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        BOOL ok = CryptGenRandom(p, (DWORD)n, b);
        CryptReleaseContext(p, 0);
        if (ok) return;
    }
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { size_t got = fread(b, 1, n, f); fclose(f); if (got == n) return; }
#endif
    fprintf(stderr, "No random numbers from the operating system: stopping\n");
    abort();
}
