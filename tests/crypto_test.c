#include "../src/crypto.h"
#include <stdio.h>
#include <string.h>
static int fails;
static void hex(const char *s, uint8_t *o) { while (*s) { unsigned v; sscanf(s, "%2x", &v); *o++ = (uint8_t)v; s += 2; } }
static void check(const char *name, const uint8_t *got, const char *want) {
    uint8_t w[128]; size_t n = strlen(want) / 2; hex(want, w);
    int ok = !memcmp(got, w, n); fails += !ok;
    printf("%-28s %s\n", name, ok ? "ok" : "FAIL");
}
int main(void) {
    uint8_t o[64], k[16], p[32];
    sha1((const uint8_t*)"abc", 3, o); check("SHA-1 abc", o, "a9993e364706816aba3e25717850c26c9cd0d89d");
    hmac_sha1((const uint8_t*)"key", 3, (const uint8_t*)"The quick brown fox jumps over the lazy dog", 43, o);
    check("HMAC-SHA1", o, "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
    pbkdf2_sha1("password", (const uint8_t*)"IEEE", 4, 4096, o, 32);
    check("PBKDF2 802.11i (IEEE)", o, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
    pbkdf2_sha1("ThisIsAPassword", (const uint8_t*)"ThisIsASSID", 11, 4096, o, 32);
    check("PBKDF2 802.11i (SSID)", o, "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af");
    aes128 c; hex("000102030405060708090a0b0c0d0e0f", k); aes128_init(&c, k);
    hex("00112233445566778899aabbccddeeff", p); aes128_encrypt(&c, p, o);
    check("AES-128 FIPS-197 enc", o, "69c4e0d86a7b0430d8cdb78070b4c55a");
    aes128_decrypt(&c, o, o); check("AES-128 FIPS-197 dec", o, "00112233445566778899aabbccddeeff");
    uint8_t wr[24]; hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5", wr);
    int r = aes_unwrap(k, wr, 24, o); fails += r != 0;
    check("AES key unwrap RFC 3394", o, "00112233445566778899aabbccddeeff");
    { /* RFC 3610 packet vector #1 (M=8, L=2) */
      uint8_t ck[16], n[13], a[8], pt[23], ct[23], mic[8], back[23];
      hex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", ck); hex("00000003020100a0a1a2a3a4a5", n);
      hex("0001020304050607", a); hex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e", pt);
      ccm_encrypt(ck, n, a, 8, pt, 23, ct, mic);
      check("CCM RFC 3610 #1 ciphertext", ct, "588c979a61c663d2f066d0c2c0f989806d5f6b61dac384");
      check("CCM RFC 3610 #1 MIC", mic, "17e8d12cfdf926e0");
      r = ccm_decrypt(ck, n, a, 8, ct, 23, mic, back); fails += r != 0;
      check("CCM decrypt + verify", back, "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e");
      mic[0] ^= 1; printf("%-28s %s\n", "CCM rejects bad MIC", ccm_decrypt(ck, n, a, 8, ct, 23, mic, back) ? "ok" : "FAIL");
    }
    return fails ? 1 : 0;
}
