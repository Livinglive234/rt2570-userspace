/* rt2570-join SSID: find the AP, open-system authenticate, associate
 * (advertising WPA2-PSK/CCMP if the AP uses RSN), then wait for EAPOL msg 1. */
#include "rt2570.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "crypto.h"
#include "passphrase.h"

static long now_ms(void) {
    struct timespec t; timespec_get(&t, TIME_UTC);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

typedef struct { uint16_t basic; int found, ch, rsn; uint8_t bssid[6]; uint16_t cap; uint8_t rates[16]; int nrates; } target;

static const uint8_t RSN_IE[] = { 48, 20, 1, 0,
    0x00,0x0f,0xac,4, 1,0, 0x00,0x0f,0xac,4, 1,0, 0x00,0x0f,0xac,2, 0,0 };

static void hdr(uint8_t *f, uint8_t fc0, const uint8_t *da, const uint8_t *sa, const uint8_t *bssid) {
    f[0] = fc0; f[1] = 0; f[2] = 0x3a; f[3] = 0x01;  /* duration 314us */
    memcpy(f + 4, da, 6); memcpy(f + 10, sa, 6); memcpy(f + 16, bssid, 6);
    f[22] = f[23] = 0;
}

static int find_ap(rt2570 *d, const char *ssid, target *t) {
    static uint8_t buf[RX_BUF]; size_t sl = strlen(ssid);
    for (int ch = 1; ch <= 13 && !t->found; ch++) {
        rt_set_channel(d, ch);
        long until = now_ms() + 250;
        while (now_ms() < until) {
            rt_rx rx; int r = rt_recv(d, buf, &rx, 50);
            if (r < 0) return -1;
            if (r == 0 || rx.crc_err || rx.len < 40) continue;
            const uint8_t *f = rx.data;
            if (f[0] != 0x80 && f[0] != 0x50) continue;
            const uint8_t *ie = f + 36, *end = f + rx.len - 4;
            int match = 0, apch = ch, rsn = 0; uint8_t rates[16]; int nr = 0; uint16_t basic = 0;
            static const uint8_t ratev[12] = {2,4,11,22,12,18,24,36,48,72,96,108};
            while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
                if (ie[0] == 0 && ie[1] == sl && !memcmp(ie + 2, ssid, sl)) match = 1;
                if (ie[0] == 3 && ie[1] == 1) apch = ie[2];
                if (ie[0] == 48) rsn = 1;
                if ((ie[0] == 1 || ie[0] == 50))
                    for (int i = 0; i < ie[1] && nr < 16; i++) {
                        uint8_t rt = ie[2+i] & 0x7f;
                        if (rt == 2 || rt == 4 || rt == 11 || rt == 22 || rt == 12 || rt == 18 ||
                            rt == 24 || rt == 36 || rt == 48 || rt == 72 || rt == 96 || rt == 108)
                        { rates[nr++] = ie[2+i];
                          if (ie[2+i] & 0x80) for (int q = 0; q < 12; q++) if (ratev[q] == rt) basic |= 1u << q; }
                    }
                ie += 2 + ie[1];
            }
            if (match && apch == ch) {
                t->found = 1; t->ch = ch; t->rsn = rsn; memcpy(t->bssid, f + 16, 6);
                t->cap = f[34] | f[35] << 8; t->basic = basic ? basic : 0x0003; memcpy(t->rates, rates, nr); t->nrates = nr;
                printf("Found \"%s\" %02x:%02x:%02x:%02x:%02x:%02x ch %d %ddBm %s\n", ssid,
                       f[16], f[17], f[18], f[19], f[20], f[21], ch, rx.rssi_dbm, rsn ? "RSN" : "open/WEP");
                break;
            }
        }
    }
    return t->found ? 0 : -1;
}

/* Wait for a management frame of subtype fc0 from the AP to us. */
static int g_trace;
static void trace(const rt_rx *rx, const uint8_t *mymac) {
    const uint8_t *f = rx->data;
    if (!g_trace || rx->len < 24 || memcmp(f + 4, mymac, 6)) return;
    printf("    [rx to us] fc %02x%02x seq %4u %s %s sig 0x%02x\n", f[0], f[1], (f[22] | f[23] << 8) >> 4,
           (f[1] & 0x08) ? "RETRY" : "     ", rx->ofdm ? "OFDM" : "CCK ", rx->signal);
}
static int wait_mgmt(rt2570 *d, const target *t, uint8_t fc0, uint8_t *out, int *olen, unsigned ms) {
    static uint8_t buf[RX_BUF];
    long until = now_ms() + ms;
    while (now_ms() < until) {
        rt_rx rx; int r = rt_recv(d, buf, &rx, 50);
        if (r < 0) return -1;
        if (r == 0 || rx.crc_err || rx.len < 28) continue;
        trace(&rx, d->mac);
        const uint8_t *f = rx.data;
        if (f[0] != fc0 || memcmp(f + 4, d->mac, 6) || memcmp(f + 10, t->bssid, 6)) continue;
        *olen = rx.len - 4; memcpy(out, f, *olen);
        return 1;
    }
    return 0;
}

/* ---------------- WPA2 4-way handshake ---------------- */
#define EK_MIC   0x0100
#define EK_SECURE 0x0200
#define EK_ACK   0x0080
#define EK_INSTALL 0x0040
#define EK_PAIRWISE 0x0008
#define EK_ENC   0x1000

static void rand_bytes(uint8_t *b, size_t n) {
    /* Nonce randomness: hash of time + counter + stack address. Fine for a test
     * tool; the full driver should use the OS RNG (getentropy / CryptGenRandom). */
    static uint32_t ctr; uint8_t seed[64], h[20]; size_t off = 0;
    while (off < n) {
        long t = now_ms(); ctr++;
        memcpy(seed, &t, sizeof t); memcpy(seed + 16, &ctr, 4);
        void *sp = &seed; memcpy(seed + 24, &sp, sizeof sp);
        sha1(seed, sizeof seed, h);
        size_t k = n - off < 20 ? n - off : 20; memcpy(b + off, h, k); off += k;
    }
}

/* Receive the next EAPOL frame from the AP. Returns its length, 0 on timeout. */
static int recv_eapol(rt2570 *d, const target *t, uint8_t *out, size_t outsz, unsigned ms) {
    static uint8_t buf[RX_BUF]; long until = now_ms() + ms;
    while (now_ms() < until) {
        rt_rx rx; if (rt_recv(d, buf, &rx, 50) != 1 || rx.crc_err) continue;
        trace(&rx, d->mac);
        const uint8_t *g = rx.data; int len = rx.len - 4;
        if ((g[0] & 0x0c) != 0x08 || memcmp(g + 4, d->mac, 6) || memcmp(g + 10, t->bssid, 6)) continue;
        if (g[1] & 0x40) continue;                     /* protected: not EAPOL */
        int h = (g[0] & 0x80) ? 26 : 24;
        if (len < h + 8 + 99 || memcmp(g + h, "\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8)) continue;
        int n = len - h - 8;                            /* skip frames too big for out, or */
        if (n > (int)outsz) continue;                   /* shorter than their length field */
        const uint8_t *e = g + h + 8;
        if (4 + (e[2] << 8 | e[3]) > n) continue;
        memcpy(out, e, n);
        return n;
    }
    return 0;
}

static void send_eapol(rt2570 *d, const target *t, const uint8_t *e, int elen) {
    uint8_t f[512]; int n;
    hdr(f, 0x08, t->bssid, d->mac, t->bssid); f[1] = 0x01;   /* data, ToDS */
    n = 24; memcpy(f + n, "\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8); n += 8;
    memcpy(f + n, e, elen); n += elen;
    rt_send(d, f, n, RATE_1M, 1);
}

static int build_key_msg(uint8_t *e, uint8_t ver, uint16_t info, const uint8_t *replay,
                         const uint8_t *nonce, const uint8_t *data, int dlen, const uint8_t *kck) {
    int body = 95 + dlen;
    memset(e, 0, 4 + body);
    e[0] = ver; e[1] = 3; e[2] = (uint8_t)(body >> 8); e[3] = (uint8_t)body;
    e[4] = 2;                                         /* RSN key descriptor */
    e[5] = info >> 8; e[6] = (uint8_t)info;
    memcpy(e + 9, replay, 8);
    if (nonce) memcpy(e + 17, nonce, 32);
    e[97] = (uint8_t)(dlen >> 8); e[98] = (uint8_t)dlen;
    if (dlen) memcpy(e + 99, data, dlen);
    uint8_t mic[20]; hmac_sha1(kck, 16, e, 4 + body, mic); memcpy(e + 81, mic, 16);
    return 4 + body;
}

static int verify_mic(uint8_t *e, int len, const uint8_t *kck) {
    uint8_t got[16], mic[20];
    if (len < 99) return -1;
    memcpy(got, e + 81, 16); memset(e + 81, 0, 16);
    hmac_sha1(kck, 16, e, len, mic);
    memcpy(e + 81, got, 16);
    return ct_equal(got, mic, 16) ? 0 : -1;
}

static int ccmp_decrypt_frame(const uint8_t *g, int len, const uint8_t key[16], uint8_t *pt, int *ptlen) {
    int qos = (g[0] & 0x80) != 0, h = qos ? 26 : 24;
    if (len < h + 8 + 8) return -1;
    const uint8_t *ch = g + h;
    uint8_t nonce[13], aad[24]; int alen = 22;
    nonce[0] = qos ? (g[24] & 0x0f) : 0;
    memcpy(nonce + 1, g + 10, 6);
    nonce[7] = ch[7]; nonce[8] = ch[6]; nonce[9] = ch[5]; nonce[10] = ch[4]; nonce[11] = ch[1]; nonce[12] = ch[0];
    aad[0] = g[0] & 0x8f; aad[1] = (uint8_t)((g[1] & ~0x38) | 0x40);
    memcpy(aad + 2, g + 4, 18);
    aad[20] = g[22] & 0x0f; aad[21] = 0;
    if (qos) { aad[22] = g[24] & 0x0f; aad[23] = 0; alen = 24; }
    *ptlen = len - h - 8 - 8;
    return ccm_decrypt(key, nonce, aad, alen, ch + 8, *ptlen, g + len - 8, pt);
}

static const char *ethertype_name(unsigned et) {
    switch (et) { case 0x0800: return "IPv4"; case 0x0806: return "ARP"; case 0x86dd: return "IPv6";
                  case 0x888e: return "EAPOL"; } return "other";
}

/* ---------- encrypted data TX ---------- */
static void send_ccmp_data(rt2570 *d, const target *t, const uint8_t *tk, uint64_t *pn,
                           const uint8_t *da, const uint8_t *payload, int plen) {
    uint8_t f[1600], aad[22], nonce[13]; int n = 0;
    f[n++] = 0x08; f[n++] = 0x41;                      /* data, ToDS, Protected */
    f[n++] = 0x3a; f[n++] = 0x01;
    memcpy(f + n, t->bssid, 6); n += 6; memcpy(f + n, d->mac, 6); n += 6; memcpy(f + n, da, 6); n += 6;
    f[n++] = 0; f[n++] = 0;                            /* seq: hardware fills */
    uint64_t p = (*pn)++;
    uint8_t ph[8] = { (uint8_t)p, (uint8_t)(p >> 8), 0, 0x20 /* ExtIV, key 0 */,
                      (uint8_t)(p >> 16), (uint8_t)(p >> 24), (uint8_t)(p >> 32), (uint8_t)(p >> 40) };
    memcpy(f + n, ph, 8); n += 8;
    nonce[0] = 0; memcpy(nonce + 1, d->mac, 6);
    for (int i = 0; i < 6; i++) nonce[7 + i] = (uint8_t)(p >> (8 * (5 - i)));
    aad[0] = f[0] & 0x8f; aad[1] = (uint8_t)((f[1] & ~0x38) | 0x40);
    memcpy(aad + 2, f + 4, 18); aad[20] = 0; aad[21] = 0;
    ccm_encrypt(tk, nonce, aad, 22, payload, plen, f + n, f + n + plen);
    n += plen + 8;
    rt_send(d, f, n, RATE_1M, 1);
}

static void send_dhcp_discover(rt2570 *d, const target *t, const uint8_t *tk, uint64_t *pn, const uint8_t xid[4]) {
    uint8_t p[8 + 20 + 8 + 300]; memset(p, 0, sizeof p);
    memcpy(p, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
    uint8_t *ip = p + 8, *udp = ip + 20, *b = udp + 8;
    int blen = 300, ulen = 8 + blen, ilen = 20 + ulen;
    ip[0] = 0x45; ip[2] = (uint8_t)(ilen >> 8); ip[3] = (uint8_t)ilen; ip[8] = 64; ip[9] = 17;
    memset(ip + 16, 0xff, 4);                          /* 0.0.0.0 -> 255.255.255.255 */
    uint32_t sum = 0; for (int i = 0; i < 20; i += 2) sum += ip[i] << 8 | ip[i+1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    ip[10] = (uint8_t)(~sum >> 8); ip[11] = (uint8_t)~sum;
    udp[1] = 68; udp[3] = 67; udp[4] = (uint8_t)(ulen >> 8); udp[5] = (uint8_t)ulen;  /* checksum 0 = none */
    b[0] = 1; b[1] = 1; b[2] = 6; memcpy(b + 4, xid, 4); b[10] = 0x80;  /* broadcast reply */
    memcpy(b + 28, d->mac, 6);
    memcpy(b + 236, "\x63\x82\x53\x63", 4);
    uint8_t opts[] = { 53, 1, 1, 55, 3, 1, 3, 6, 255 }; memcpy(b + 240, opts, sizeof opts);
    static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    send_ccmp_data(d, t, tk, pn, bcast, p, (int)sizeof p);
}

static int wpa2_handshake(rt2570 *d, const target *t, const uint8_t pmk[32]) {
    uint8_t e[512], m[512], snonce[32], anonce[32], ptk[48];
    int len = 0;
    /* Message 1 */
    long until = now_ms() + 3000;
    while (now_ms() < until) {
        len = recv_eapol(d, t, e, sizeof e, 200);
        if (!len) continue;
        unsigned info = e[5] << 8 | e[6];
        if ((info & (EK_ACK | EK_PAIRWISE | EK_MIC)) == (EK_ACK | EK_PAIRWISE)) break;
        len = 0;
    }
    if (!len) { fprintf(stderr, "No EAPOL message 1.\n"); return -1; }
    printf("4-way 1/4 received (key info 0x%04x)\n", e[5] << 8 | e[6]);
    if ((e[6] & 7) != 2) { fprintf(stderr, "Unsupported key descriptor version %d (need 2: HMAC-SHA1/AES)\n", e[6] & 7); return -1; }
    memcpy(anonce, e + 17, 32);
    uint8_t ver = e[0], replay[8]; memcpy(replay, e + 9, 8);
    rand_bytes(snonce, 32);

    /* PTK = PRF-512(PMK, "Pairwise key expansion", min/max(AA,SPA) || min/max(ANonce,SNonce)) */
    uint8_t data[76]; int c = memcmp(t->bssid, d->mac, 6) < 0;
    memcpy(data, c ? t->bssid : d->mac, 6); memcpy(data + 6, c ? d->mac : t->bssid, 6);
    c = memcmp(anonce, snonce, 32) < 0;
    memcpy(data + 12, c ? anonce : snonce, 32); memcpy(data + 44, c ? snonce : anonce, 32);
    prf_sha1(pmk, 32, "Pairwise key expansion", data, 76, ptk, 48);
    const uint8_t *kck = ptk, *kek = ptk + 16, *tk = ptk + 32;

    /* Message 2, retried until message 3 arrives */
    int mlen = build_key_msg(m, ver, 0x0002 | EK_PAIRWISE | EK_MIC, replay, snonce, RSN_IE, sizeof RSN_IE, kck);
    int got3 = 0;
    for (int tries = 0; tries < 4 && !got3; tries++) {
        send_eapol(d, t, m, mlen);
        if (tries == 0) printf("4-way 2/4 sent\n");
        long u2 = now_ms() + 1000;
        while (now_ms() < u2) {
            len = recv_eapol(d, t, e, sizeof e, 200);
            if (!len) continue;
            unsigned info = e[5] << 8 | e[6];
            if ((info & (EK_ACK | EK_MIC | EK_INSTALL)) == (EK_ACK | EK_MIC | EK_INSTALL)) { got3 = 1; break; }
        }
    }
    if (!got3) { fprintf(stderr, "No message 3: the passphrase is probably wrong.\n"); return -1; }
    int elen = 4 + (e[2] << 8 | e[3]);
    if (elen > len) { fprintf(stderr, "Truncated message 3\n"); return -1; }
    if (verify_mic(e, elen, kck)) { fprintf(stderr, "Message 3 MIC check failed\n"); return -1; }
    if (memcmp(e + 17, anonce, 32)) { fprintf(stderr, "Message 3 ANonce mismatch\n"); return -1; }
    printf("4-way 3/4 received, MIC verified\n");
    memcpy(replay, e + 9, 8);

    /* Unwrap key data: find GTK KDE (dd len 00-0f-ac 01) */
    int kdlen = e[97] << 8 | e[98];
    uint8_t kd[256], gtk[32]; int gtklen = 0, gtkid = 0;
    if (kdlen < 24 || kdlen > 256 + 8 || 99 + kdlen > elen || aes_unwrap(kek, e + 99, kdlen, kd)) {
        fprintf(stderr, "Key data unwrap failed\n"); return -1;
    }
    for (int i = 0; i + 2 <= kdlen - 8; ) {
        uint8_t id = kd[i], l = kd[i+1];
        if (id == 0xdd && l == 0) break;              /* padding */
        if (i + 2 + l > kdlen - 8) break;             /* element runs past the key data */
        if (id == 0xdd && l >= 6 && !memcmp(kd + i + 2, "\x00\x0f\xac\x01", 4)) {
            gtkid = kd[i+6] & 3; gtklen = l - 6; if (gtklen > 32) gtklen = 32;
            memcpy(gtk, kd + i + 8, gtklen);
        }
        i += 2 + l;
    }
    if (gtklen != 16) { fprintf(stderr, "No usable CCMP GTK in message 3 (len %d)\n", gtklen); return -1; }

    /* Message 4 */
    mlen = build_key_msg(m, ver, 0x0002 | EK_PAIRWISE | EK_MIC | EK_SECURE, replay, NULL, NULL, 0, kck);
    send_eapol(d, t, m, mlen);
    printf("  3/4 replay ctr %02x%02x\n", replay[6], replay[7]);
    printf("4-way 4/4 sent: pairwise key and group key %d installed\n", gtkid);

    /* Stay connected ~30 s: answer repeated 3/4s, decrypt traffic, and do a DHCP
     * DISCOVER/OFFER round trip through the AP to prove encrypted TX + RX end to end. */
    static uint8_t buf[RX_BUF]; uint8_t pt[2400];
    int ok_g = 0, ok_u = 0, bad = 0, resend3 = 0, offers = 0, kicked = 0, sent_dhcp = 0;
    uint64_t pn = 1; uint8_t xid[4]; rand_bytes(xid, 4);
    long start = now_ms(), next_dhcp = start + 1000;
    until = start + 30000;
    while (now_ms() < until && !kicked && !offers) {
        if (now_ms() >= next_dhcp && sent_dhcp < 5) {
            send_dhcp_discover(d, t, tk, &pn, xid); sent_dhcp++;
            printf("  [%4.1fs] sent encrypted DHCP DISCOVER #%d (PN %llu)\n",
                   (now_ms() - start) / 1000.0, sent_dhcp, (unsigned long long)(pn - 1));
            next_dhcp = now_ms() + 3000;
        }
        rt_rx rx; if (rt_recv(d, buf, &rx, 50) != 1 || rx.crc_err) continue;
        const uint8_t *g = rx.data; int flen = rx.len - 4;
        if ((g[0] == 0xc0 || g[0] == 0xa0) && flen >= 26 && !memcmp(g + 4, d->mac, 6) && !memcmp(g + 10, t->bssid, 6)) {
            printf("  [%4.1fs] AP sent %s, reason %u\n", (now_ms() - start) / 1000.0,
                   g[0] == 0xc0 ? "DEAUTH" : "DISASSOC", g[24] | g[25] << 8);
            kicked = 1; break;
        }
        if ((g[0] & 0x0c) != 0x08 || memcmp(g + 10, t->bssid, 6)) continue;
        if (!(g[1] & 0x40)) {
            if (flen > 40 && !memcmp(g + 4, d->mac, 6)) {
                int h = (g[0] & 0x80) ? 26 : 24;
                const uint8_t *k = g + h + 8;
                if (!memcmp(g + h, "\xaa\xaa\x03\x00\x00\x00\x88\x8e", 8) && flen - h - 8 >= 99 &&
                    (k[6] & EK_INSTALL)) {
                    if (!(g[1] & 0x08) || memcmp(k + 9, replay, 8)) {   /* count only new 3/4s, not link retries */
                        resend3++;
                        printf("  AP re-sent 3/4 at EAPOL level (replay ctr %02x%02x): answering\n", k[15], k[16]);
                        memcpy(replay, k + 9, 8);
                        mlen = build_key_msg(m, ver, 0x0002 | EK_PAIRWISE | EK_MIC | EK_SECURE, replay, NULL, NULL, 0, kck);
                        send_eapol(d, t, m, mlen);
                    }
                }
            }
            continue;
        }
        int group = g[4] & 1, plen;
        if (!group && memcmp(g + 4, d->mac, 6)) continue;
        int h = (g[0] & 0x80) ? 26 : 24;
        if (group && ((g[h+3] >> 6) & 3) != gtkid) continue;
        if (ccmp_decrypt_frame(g, flen, group ? gtk : tk, pt, &plen)) { bad++; continue; }
        if (group) ok_g++; else ok_u++;
        /* DHCP OFFER? LLC(8) IPv4(20+) UDP(8) BOOTP */
        if (plen > 8 + 20 + 8 + 240 && pt[6] == 0x08 && pt[7] == 0x00 && pt[8 + 9] == 17) {
            int ihl = (pt[8] & 0x0f) * 4; const uint8_t *u = pt + 8 + ihl, *bp = u + 8;
            if ((u[2] << 8 | u[3]) == 68 && bp[0] == 2 && !memcmp(bp + 4, xid, 4)) {
                printf("  [%4.1fs] DHCP OFFER received (%s): your IP %u.%u.%u.%u from server %u.%u.%u.%u\n",
                       (now_ms() - start) / 1000.0, group ? "broadcast" : "unicast to us",
                       bp[16], bp[17], bp[18], bp[19], pt[8+12], pt[8+13], pt[8+14], pt[8+15]);
                offers++;
            }
        }
    }
    printf("Result after %.1fs: %d group + %d unicast frames decrypted, %d MIC failures, "
           "%d EAPOL-level 3/4 resends, %s, %s\n", (now_ms() - start) / 1000.0, ok_g, ok_u, bad, resend3,
           kicked ? "KICKED by AP" : "still associated", offers ? "DHCP round trip OK" : "no DHCP offer");
    memset(ptk, 0, sizeof ptk); memset(gtk, 0, sizeof gtk);
    return (offers && !kicked) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: rt2570-join SSID\n"); return 2; }
    const char *ssid = argv[1];
    g_trace = getenv("RT2570_TRACE") != NULL;
    if (strlen(ssid) > 32) { fprintf(stderr, "SSID too long\n"); return 2; }
    uint8_t pmk[32]; int pmk_ok = 0;
    {
        char pass[128];
        if (read_passphrase("WPA2 passphrase (empty = association only): ", pass, sizeof pass) == 0 && pass[0]) {
            size_t pl = strlen(pass);
            if (pl < 8 || pl > 63) { fprintf(stderr, "passphrase must be 8-63 characters\n"); return 2; }
            pbkdf2_sha1(pass, (const uint8_t *)ssid, strlen(ssid), 4096, pmk, 32);
            pmk_ok = 1;
        }
        memset(pass, 0, sizeof pass);
    }
    rt2570 d; int r = rt_open(&d);
    if (r) { fprintf(stderr, "open failed (%d)\n", r); rt_close(&d); return 1; }
    if (rt_radio_on(&d)) { rt_close(&d); return 1; }
    rt_rx_enable(&d, 0);

    target t = {0}; int rc = 1;
    if (find_ap(&d, ssid, &t)) { fprintf(stderr, "network not found\n"); goto out; }
    rt_set_channel(&d, t.ch);
    if (getenv("RT2570_BASIC")) t.basic = (uint16_t)strtol(getenv("RT2570_BASIC"), NULL, 0);
    rt_config_bss(&d, t.bssid, t.basic, (t.cap & 0x0400) != 0);
    printf("Basic rates bitmap 0x%03x, %s slot\n", t.basic, (t.cap & 0x0400) ? "short" : "long");

    uint8_t f[512], resp[2400]; int n, rl;

    /* Authentication: open system, seq 1 */
    for (int tries = 0; tries < 5; tries++) {
        hdr(f, 0xb0, t.bssid, d.mac, t.bssid);
        n = 24; f[n++] = 0; f[n++] = 0; f[n++] = 1; f[n++] = 0; f[n++] = 0; f[n++] = 0;
        rt_send(&d, f, n, RATE_1M, 1);
        if ((r = wait_mgmt(&d, &t, 0xb0, resp, &rl, 300)) == 1) break;
    }
    if (r != 1) { fprintf(stderr, "no authentication response\n"); goto out; }
    unsigned st = resp[28] | resp[29] << 8;
    printf("Auth response: seq %u status %u%s\n", resp[26] | resp[27] << 8, st, st ? " (rejected)" : " (ok)");
    if (st) goto out;

    /* Association request */
    for (int tries = 0; tries < 5; tries++) {
        hdr(f, 0x00, t.bssid, d.mac, t.bssid);
        n = 24;
        uint16_t cap = 0x0001 | (t.cap & 0x0420) | (t.rsn ? 0x0010 : 0); /* ESS, short preamble/slot, privacy */
        f[n++] = cap & 0xff; f[n++] = cap >> 8;
        f[n++] = 10; f[n++] = 0;                     /* listen interval */
        f[n++] = 0; f[n++] = (uint8_t)strlen(ssid); memcpy(f + n, ssid, strlen(ssid)); n += (int)strlen(ssid);
        int nb = t.nrates > 8 ? 8 : t.nrates;
        f[n++] = 1; f[n++] = (uint8_t)nb; memcpy(f + n, t.rates, nb); n += nb;
        if (t.nrates > 8) { f[n++] = 50; f[n++] = (uint8_t)(t.nrates - 8); memcpy(f + n, t.rates + 8, t.nrates - 8); n += t.nrates - 8; }
        if (t.rsn) { memcpy(f + n, RSN_IE, sizeof RSN_IE); n += sizeof RSN_IE; }
        rt_send(&d, f, n, RATE_1M, 1);
        if ((r = wait_mgmt(&d, &t, 0x10, resp, &rl, 400)) == 1) break;
    }
    if (r != 1) { fprintf(stderr, "no association response\n"); goto out; }
    st = resp[26] | resp[27] << 8;
    unsigned aid = (resp[28] | resp[29] << 8) & 0x3fff;
    printf("Assoc response: status %u%s, AID %u\n", st, st ? " (rejected)" : " (ok)", aid);
    if (st) goto out;
    rc = 0;

    if (t.rsn) {
        if (!pmk_ok) {
            fprintf(stderr, "No passphrase given: stopping after association.\n");
            if (g_trace) { uint8_t e[512]; long u = now_ms() + 2500; while (now_ms() < u) recv_eapol(&d, &t, e, sizeof e, 100); }
        }
        else rc = wpa2_handshake(&d, &t, pmk) ? 1 : 0;
        hdr(f, 0xc0, t.bssid, d.mac, t.bssid); f[24] = 3; f[25] = 0;  /* deauth: leaving */
        rt_send(&d, f, 26, RATE_1M, 1);
        printf("Sent deauthentication.\n");
    }
out:
    rt_radio_off(&d);
    rt_close(&d);
    return rc;
}
