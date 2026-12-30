#include "wlan.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
static CRITICAL_SECTION tx_lock; static int tx_lock_init;
static void lock(void)   { if (!tx_lock_init) { InitializeCriticalSection(&tx_lock); tx_lock_init = 1; } EnterCriticalSection(&tx_lock); }
static void unlock(void) { LeaveCriticalSection(&tx_lock); }
#else
#include <pthread.h>
#include <sys/time.h>
static pthread_mutex_t tx_lock = PTHREAD_MUTEX_INITIALIZER;
static void lock(void)   { pthread_mutex_lock(&tx_lock); }
static void unlock(void) { pthread_mutex_unlock(&tx_lock); }
#endif

#define LOG(...) do { if (l->verbose) { printf(__VA_ARGS__); fflush(stdout); } } while (0)


long wlan_now_ms(void) {
#ifdef _WIN32
    return (long)GetTickCount();
#else
    struct timeval tv; gettimeofday(&tv, NULL);
    return tv.tv_sec * 1000L + tv.tv_usec / 1000;
#endif
}

void wlan_rand(uint8_t *b, unsigned n) {
#ifdef _WIN32
    HCRYPTPROV p;
    if (CryptAcquireContextA(&p, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(p, n, b); CryptReleaseContext(p, 0); return;
    }
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { size_t got = fread(b, 1, n, f); fclose(f); if (got == n) return; }
#endif
    /* last resort */
    static uint32_t ctr; uint8_t seed[32], h[20]; unsigned off = 0;
    while (off < n) {
        long t = wlan_now_ms(); ctr++;
        memcpy(seed, &t, sizeof t); memcpy(seed + 16, &ctr, 4);
        sha1(seed, sizeof seed, h);
        unsigned k = n - off < 20 ? n - off : 20; memcpy(b + off, h, k); off += k;
    }
}

static void mgmt_hdr(uint8_t *f, uint8_t fc0, const uint8_t *da, const uint8_t *sa, const uint8_t *bssid) {
    f[0] = fc0; f[1] = 0; f[2] = 0x3a; f[3] = 0x01;
    memcpy(f + 4, da, 6); memcpy(f + 10, sa, 6); memcpy(f + 16, bssid, 6);
    f[22] = f[23] = 0;
}

static int send_locked(wlan_link *l, const uint8_t *f, int n, int rate, int ack) {
    lock(); int r = rt_send(l->d, f, n, rate, ack); unlock(); return r;
}

/* ---------------- scan ---------------- */
static int find_ap(wlan_link *l) {
    static uint8_t buf[RX_BUF]; size_t sl = strlen(l->ssid);
    static const uint8_t ratev[12] = {2,4,11,22,12,18,24,36,48,72,96,108};
    for (int pass = 0; pass < 2; pass++)
    for (int ch = 1; ch <= 13; ch++) {
        rt_set_channel(l->d, ch);
        long until = wlan_now_ms() + 250;
        while (wlan_now_ms() < until) {
            rt_rx rx; int r = rt_recv(l->d, buf, &rx, 50);
            if (r < 0) return -1;
            if (r == 0 || rx.crc_err || rx.len < 40) continue;
            const uint8_t *f = rx.data;
            if (f[0] != 0x80 && f[0] != 0x50) continue;
            const uint8_t *ie = f + 36, *end = f + rx.len - 4;
            int match = 0, apch = ch, rsn = 0, nr = 0; uint8_t rates[16]; uint16_t basic = 0;
            while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
                if (ie[0] == 0 && ie[1] == sl && !memcmp(ie + 2, l->ssid, sl)) match = 1;
                if (ie[0] == 3 && ie[1] == 1) apch = ie[2];
                if (ie[0] == 48) rsn = 1;
                if (ie[0] == 1 || ie[0] == 50)
                    for (int i = 0; i < ie[1] && nr < 16; i++) {
                        uint8_t rt = ie[2+i] & 0x7f;
                        for (int q = 0; q < 12; q++) if (ratev[q] == rt) {
                            rates[nr++] = ie[2+i];
                            if (ie[2+i] & 0x80) basic |= 1u << q;
                            break;
                        }
                    }
                ie += 2 + ie[1];
            }
            if (match && apch == ch) {
                l->ch = ch; l->rsn = rsn; memcpy(l->bssid, f + 16, 6);
                l->cap = f[34] | f[35] << 8; l->basic = basic ? basic : 0x0003;
                memcpy(l->rates, rates, nr); l->nrates = nr; l->rssi = rx.rssi_dbm;
                LOG("Found \"%s\" %02x:%02x:%02x:%02x:%02x:%02x ch %d %ddBm %s\n", l->ssid,
                    f[16], f[17], f[18], f[19], f[20], f[21], ch, rx.rssi_dbm, rsn ? "WPA2" : "open");
                return 0;
            }
        }
    }
    return -1;
}

int wlan_scan(rt2570 *d, wlan_bss *out, int max, unsigned dwell_ms) {
    static uint8_t buf[RX_BUF]; int n = 0;
    rt_rx_enable(d, 0);
    for (int ch = 1; ch <= 13; ch++) {
        rt_set_channel(d, ch);
        long until = wlan_now_ms() + dwell_ms;
        while (wlan_now_ms() < until) {
            rt_rx rx; int r = rt_recv(d, buf, &rx, 50);
            if (r < 0) return -1;
            if (r == 0 || rx.crc_err || rx.len < 40) continue;
            const uint8_t *f = rx.data;
            if (f[0] != 0x80 && f[0] != 0x50) continue;
            const uint8_t *ie = f + 36, *end = f + rx.len - 4;
            wlan_bss b; memset(&b, 0, sizeof b); b.ch = ch; b.rssi = rx.rssi_dbm;
            int have_ssid = 0;
            while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
                if (ie[0] == 0 && ie[1] <= 32) { memcpy(b.ssid, ie + 2, ie[1]); have_ssid = ie[1] && ie[2]; }
                if (ie[0] == 3 && ie[1] == 1) b.ch = ie[2];
                if (ie[0] == 48) b.rsn = 1;
                ie += 2 + ie[1];
            }
            if (!have_ssid || b.ch != ch) continue;
            for (const char *c = b.ssid; *c; c++) if ((unsigned char)*c < 32) { have_ssid = 0; break; }
            if (!have_ssid) continue;
            memcpy(b.bssid, f + 16, 6);
            int i; for (i = 0; i < n; i++) if (!strcmp(out[i].ssid, b.ssid)) break;
            if (i < n) { if (b.rssi > out[i].rssi) out[i] = b; }
            else if (n < max) out[n++] = b;
        }
    }
    for (int i = 1; i < n; i++)
        for (int j = i; j > 0 && out[j].rssi > out[j-1].rssi; j--) { wlan_bss t = out[j]; out[j] = out[j-1]; out[j-1] = t; }
    return n;
}

/* Copies the next fc0 frame from our AP into out (outsz bytes); larger frames are skipped. */
static int wait_mgmt(wlan_link *l, uint8_t fc0, uint8_t *out, size_t outsz, int *olen, unsigned ms) {
    static uint8_t buf[RX_BUF]; long until = wlan_now_ms() + ms;
    while (wlan_now_ms() < until) {
        rt_rx rx; int r = rt_recv(l->d, buf, &rx, 50);
        if (r < 0) return -1;
        if (r == 0 || rx.crc_err || rx.len < 28) continue;
        const uint8_t *f = rx.data;
        if (f[0] != fc0 || memcmp(f + 4, l->d->mac, 6) || memcmp(f + 10, l->bssid, 6)) continue;
        if (rx.len - 4 > (int)outsz) continue;
        *olen = rx.len - 4; memcpy(out, f, *olen);
        return 1;
    }
    return 0;
}

/* ---------------- EAPOL helpers ---------------- */
static int build_key_msg(uint8_t *e, uint8_t ver, uint16_t info, const uint8_t *replay,
                         const uint8_t *nonce, const uint8_t *data, int dlen, const uint8_t *kck) {
    int body = 95 + dlen;
    memset(e, 0, 4 + body);
    e[0] = ver; e[1] = 3; e[2] = (uint8_t)(body >> 8); e[3] = (uint8_t)body;
    e[4] = 2; e[5] = info >> 8; e[6] = (uint8_t)info;
    memcpy(e + 9, replay, 8);
    if (nonce) memcpy(e + 17, nonce, 32);
    e[97] = (uint8_t)(dlen >> 8); e[98] = (uint8_t)dlen;
    if (dlen) memcpy(e + 99, data, dlen);
    uint8_t mic[20]; hmac_sha1(kck, 16, e, 4 + body, mic); memcpy(e + 81, mic, 16);
    return 4 + body;
}

int wlan_verify_mic(uint8_t *e, int len, const uint8_t *kck) {
    uint8_t got[16], mic[20];
    if (len < 99) return -1;                           /* shorter than an EAPOL-Key frame */
    memcpy(got, e + 81, 16); memset(e + 81, 0, 16);
    hmac_sha1(kck, 16, e, len, mic);
    memcpy(e + 81, got, 16);
    return ct_equal(got, mic, 16) ? 0 : -1;
}

/* Unencrypted EAPOL to the AP (only used before keys are installed). */
static void send_eapol_plain(wlan_link *l, const uint8_t *e, int elen) {
    uint8_t f[600]; int n = 24;
    mgmt_hdr(f, 0x08, l->bssid, l->d->mac, l->bssid); f[1] = 0x01;
    memcpy(f + n, LLC_EAPOL, 8); n += 8; memcpy(f + n, e, elen); n += elen;
    send_locked(l, f, n, RATE_1M, 1);
}

static void send_ccmp(wlan_link *l, const uint8_t *da, const uint8_t *payload, int plen, int rate) {
    uint8_t f[2400]; int n = 0;
    if (plen > 2300) return;
    lock();
    f[n++] = 0x08; f[n++] = 0x41;                      /* data, ToDS, Protected */
    f[n++] = 0x3a; f[n++] = 0x01;
    memcpy(f + n, l->bssid, 6); n += 6; memcpy(f + n, l->d->mac, 6); n += 6; memcpy(f + n, da, 6); n += 6;
    f[n++] = 0; f[n++] = 0;
    uint64_t p = l->tx_pn++;
    int hw = l->d->hwcrypt;
    uint8_t ph[8] = { (uint8_t)p, (uint8_t)(p >> 8), 0, 0x20,
                      (uint8_t)(p >> 16), (uint8_t)(p >> 24), (uint8_t)(p >> 32), (uint8_t)(p >> 40) };
    memcpy(f + n, ph, 8); n += 8;
    if (hw) {                                          /* the chip encrypts and adds the MIC */
        memcpy(f + n, payload, plen); n += plen;
        rt_send_hwccmp(l->d, f, n, 24, 0, rate);
        unlock(); return;
    }
    n = wlan_ccmp_seal(f, 24, payload, plen, l->ptk + 32, p, 0);
    rt_send(l->d, f, n, rate, !(da[0] & 1) || 1);     /* frames go to the AP: always unicast at 802.11 */
    unlock();
}

int wlan_ccmp_seal(uint8_t *f, int hlen, const uint8_t *pl, int plen, const uint8_t key[16], uint64_t pn, int keyid) {
    uint8_t *c = f + hlen, nonce[13], aad[22];
    c[0] = (uint8_t)pn; c[1] = (uint8_t)(pn >> 8); c[2] = 0; c[3] = (uint8_t)(0x20 | keyid << 6);
    for (int i = 0; i < 4; i++) c[4 + i] = (uint8_t)(pn >> (16 + 8 * i));
    nonce[0] = 0; memcpy(nonce + 1, f + 10, 6);
    for (int i = 0; i < 6; i++) nonce[7 + i] = (uint8_t)(pn >> (8 * (5 - i)));
    aad[0] = f[0] & 0x8f; aad[1] = (uint8_t)((f[1] & ~0x38) | 0x40);
    memcpy(aad + 2, f + 4, 18); aad[20] = f[22] & 0x0f; aad[21] = 0;
    ccm_encrypt(key, nonce, aad, 22, pl, plen, c + 8, c + 8 + plen);
    return hlen + 8 + plen + 8;
}

int wlan_ccmp_decrypt(const uint8_t *g, int len, const uint8_t key[16], uint8_t *pt, int *ptlen, uint64_t *pn) {
    int qos = (g[0] & 0x80) != 0, h = qos ? 26 : 24;
    if (len < h + 8 + 8) return -1;
    const uint8_t *ch = g + h;
    uint8_t nonce[13], aad[24]; int alen = 22;
    nonce[0] = qos ? (g[24] & 0x0f) : 0;
    memcpy(nonce + 1, g + 10, 6);
    nonce[7] = ch[7]; nonce[8] = ch[6]; nonce[9] = ch[5]; nonce[10] = ch[4]; nonce[11] = ch[1]; nonce[12] = ch[0];
    *pn = (uint64_t)ch[0] | (uint64_t)ch[1] << 8 | (uint64_t)ch[4] << 16 | (uint64_t)ch[5] << 24 |
          (uint64_t)ch[6] << 32 | (uint64_t)ch[7] << 40;
    aad[0] = g[0] & 0x8f; aad[1] = (uint8_t)((g[1] & ~0x38) | 0x40);
    memcpy(aad + 2, g + 4, 18);
    aad[20] = g[22] & 0x0f; aad[21] = 0;
    if (qos) { aad[22] = g[24] & 0x0f; aad[23] = 0; alen = 24; }
    *ptlen = len - h - 8 - 8;
    return ccm_decrypt(key, nonce, aad, alen, ch + 8, *ptlen, g + len - 8, pt);
}

/* e is an EAPOL-Key frame of elen bytes whose MIC was checked. */
static int extract_gtk(wlan_link *l, const uint8_t *e, int elen) {
    int kdlen = e[97] << 8 | e[98];
    uint8_t kd[512];
    if (kdlen < 24 || kdlen > (int)sizeof kd || 99 + kdlen > elen || aes_unwrap(l->ptk + 16, e + 99, kdlen, kd)) return -1;
    for (int i = 0; i + 2 <= kdlen - 8; ) {
        uint8_t id = kd[i], len = kd[i+1];
        if (i + 2 + len > kdlen - 8) break;             /* element runs past the key data */
        if (id == 0xdd && len == 0) break;
        if (id == 0xdd && len == 22 && !memcmp(kd + i + 2, "\x00\x0f\xac\x01", 4)) {
            l->gtkid = kd[i+6] & 3; memcpy(l->gtk, kd + i + 8, 16); l->rx_pn_gc = 0;
            if (l->d->hwcrypt) rt_set_keys(l->d, l->ptk + 32, l->gtk, l->gtkid);
            return 0;
        }
        i += 2 + len;
    }
    return -1;
}

/* ---------------- 4-way handshake ---------------- */
/* Copies the EAPOL frame into out (outsz bytes). Frames that don't fit, or whose own
 * length field claims more than arrived, are skipped: they come from the air unauthenticated. */
static int recv_eapol_plain(wlan_link *l, uint8_t *out, size_t outsz, unsigned ms) {
    static uint8_t buf[RX_BUF]; long until = wlan_now_ms() + ms;
    while (wlan_now_ms() < until) {
        rt_rx rx; if (rt_recv(l->d, buf, &rx, 50) != 1 || rx.crc_err) continue;
        const uint8_t *g = rx.data; int len = rx.len - 4;
        if ((g[0] & 0x0c) != 0x08 || (g[1] & 0x40) || memcmp(g + 4, l->d->mac, 6) || memcmp(g + 10, l->bssid, 6)) continue;
        int h = (g[0] & 0x80) ? 26 : 24;
        if (len < h + 8 + 99 || memcmp(g + h, LLC_EAPOL, 8)) continue;
        int n = len - h - 8;
        if (n > (int)outsz) continue;
        const uint8_t *e = g + h + 8;
        if (4 + (e[2] << 8 | e[3]) > n) continue;
        memcpy(out, e, n);
        return n;
    }
    return 0;
}

static int four_way(wlan_link *l) {
    uint8_t e[600], m[600], snonce[32], anonce[32]; int len = 0;
    long until = wlan_now_ms() + 3000;
    while (wlan_now_ms() < until) {
        len = recv_eapol_plain(l, e, sizeof e, 200);
        if (len && ((e[5] << 8 | e[6]) & (EK_ACK | EK_PAIRWISE | EK_MIC)) == (EK_ACK | EK_PAIRWISE)) break;
        len = 0;
    }
    if (!len) { LOG("no EAPOL message 1\n"); return -1; }
    if ((e[6] & 7) != 2) { LOG("unsupported key descriptor version %d\n", e[6] & 7); return -1; }
    memcpy(anonce, e + 17, 32); memcpy(l->anonce, anonce, 32); l->eapol_ver = e[0]; memcpy(l->replay, e + 9, 8);
    wlan_rand(snonce, 32);
    uint8_t data[76]; int c = memcmp(l->bssid, l->d->mac, 6) < 0;
    memcpy(data, c ? l->bssid : l->d->mac, 6); memcpy(data + 6, c ? l->d->mac : l->bssid, 6);
    c = memcmp(anonce, snonce, 32) < 0;
    memcpy(data + 12, c ? anonce : snonce, 32); memcpy(data + 44, c ? snonce : anonce, 32);
    prf_sha1(l->pmk, 32, "Pairwise key expansion", data, 76, l->ptk, 48);

    int mlen = build_key_msg(m, l->eapol_ver, 0x0002 | EK_PAIRWISE | EK_MIC, l->replay, snonce, RSN_IE, sizeof RSN_IE, l->ptk);
    int got3 = 0;
    for (int tries = 0; tries < 4 && !got3; tries++) {
        send_eapol_plain(l, m, mlen);
        long u2 = wlan_now_ms() + 1000;
        while (wlan_now_ms() < u2) {
            len = recv_eapol_plain(l, e, sizeof e, 200);
            if (len && ((e[5] << 8 | e[6]) & (EK_ACK | EK_MIC | EK_INSTALL)) == (EK_ACK | EK_MIC | EK_INSTALL)) { got3 = 1; break; }
        }
    }
    if (!got3) { LOG("no message 3 (wrong passphrase?)\n"); return -1; }
    int elen = 4 + (e[2] << 8 | e[3]);
    if (elen > len || wlan_verify_mic(e, elen, l->ptk) || memcmp(e + 17, anonce, 32)) { LOG("message 3 failed checks\n"); return -1; }
    memcpy(l->replay, e + 9, 8);
    if (extract_gtk(l, e, elen)) { LOG("no CCMP group key in message 3\n"); return -1; }
    mlen = build_key_msg(m, l->eapol_ver, 0x0002 | EK_PAIRWISE | EK_MIC | EK_SECURE, l->replay, NULL, NULL, 0, l->ptk);
    send_eapol_plain(l, m, mlen);
    l->tx_pn = 1; l->rx_pn_uc = 0; l->keys = 1;
    LOG("WPA2 keys installed (group key %d)\n", l->gtkid);
    return 0;
}

/* ---------------- join / leave ---------------- */
int wlan_join(wlan_link *l) {
    uint8_t f[512], resp[2400]; int n, rl, r = 0;
    l->keys = 0;
    rt_rx_enable(l->d, 0);
    if (find_ap(l)) { LOG("network \"%s\" not found\n", l->ssid); return -1; }
    if (l->rsn && !l->have_pmk) { LOG("network needs a passphrase\n"); return -1; }
    rt_set_channel(l->d, l->ch);
    rt_set_keys(l->d, NULL, NULL, 0);
    l->d->short_pre = l->opt_shortpre && (l->cap & 0x0020);
    rt_config_bss(l->d, l->bssid, l->basic, (l->cap & 0x0400) != 0);

    for (int tries = 0; tries < 5; tries++) {
        mgmt_hdr(f, 0xb0, l->bssid, l->d->mac, l->bssid);
        n = 24; f[n++] = 0; f[n++] = 0; f[n++] = 1; f[n++] = 0; f[n++] = 0; f[n++] = 0;
        send_locked(l, f, n, RATE_1M, 1);
        if ((r = wait_mgmt(l, 0xb0, resp, sizeof resp, &rl, 300)) == 1) break;
    }
    if (r != 1 || rl < 30 || (resp[28] | resp[29] << 8)) { LOG("authentication failed\n"); return -1; }

    for (int tries = 0; tries < 5; tries++) {
        mgmt_hdr(f, 0x00, l->bssid, l->d->mac, l->bssid); n = 24;
        uint16_t cap = 0x0001 | (l->cap & 0x0420) | (l->rsn ? 0x0010 : 0);
        f[n++] = cap & 0xff; f[n++] = cap >> 8; f[n++] = 10; f[n++] = 0;
        size_t sl = strlen(l->ssid);
        f[n++] = 0; f[n++] = (uint8_t)sl; memcpy(f + n, l->ssid, sl); n += (int)sl;
        int nb = l->nrates > 8 ? 8 : l->nrates;
        f[n++] = 1; f[n++] = (uint8_t)nb; memcpy(f + n, l->rates, nb); n += nb;
        if (l->nrates > 8) { f[n++] = 50; f[n++] = (uint8_t)(l->nrates - 8); memcpy(f + n, l->rates + 8, l->nrates - 8); n += l->nrates - 8; }
        if (l->rsn) { memcpy(f + n, RSN_IE, sizeof RSN_IE); n += sizeof RSN_IE; }
        send_locked(l, f, n, RATE_1M, 1);
        if ((r = wait_mgmt(l, 0x10, resp, sizeof resp, &rl, 400)) == 1) break;
    }
    if (r != 1 || rl < 30 || (resp[26] | resp[27] << 8)) { LOG("association failed\n"); return -1; }
    LOG("Associated, AID %u\n", (resp[28] | resp[29] << 8) & 0x3fff);

    if (l->rsn && four_way(l)) return -1;
    if (l->rsn && l->opt_hwcrypt) { rt_set_keys(l->d, l->ptk + 32, l->gtk, l->gtkid); LOG("Hardware encryption on\n"); }
    if (l->d->short_pre) LOG("Short preamble on\n");
    l->last_beacon_ms = wlan_now_ms();
    l->last_rx_seq = 0xffff;
    return 0;
}

void wlan_leave(wlan_link *l) {
    uint8_t f[26];
    mgmt_hdr(f, 0xc0, l->bssid, l->d->mac, l->bssid); f[24] = 3; f[25] = 0;
    send_locked(l, f, 26, RATE_1M, 1);
    rt_set_keys(l->d, NULL, NULL, 0);
    l->keys = 0;
    memset(l->ptk, 0, sizeof l->ptk); memset(l->gtk, 0, sizeof l->gtk);
}

/* ---------------- data path ---------------- */
int wlan_send_eth(wlan_link *l, const uint8_t *eth, int len) {
    if (len < 14 || len > 1514 + 4) return -1;
    if (l->rsn && !l->keys) return -1;
    uint8_t p[1600];
    memcpy(p, "\xaa\xaa\x03\x00\x00\x00", 6);
    memcpy(p + 6, eth + 12, len - 12);                 /* ethertype + payload */
    if (l->rsn) { send_ccmp(l, eth, p, len - 12 + 6, l->data_rate); return 0; }
    uint8_t f[1700]; int n = 0;
    f[n++] = 0x08; f[n++] = 0x01; f[n++] = 0x3a; f[n++] = 0x01;
    memcpy(f + n, l->bssid, 6); n += 6; memcpy(f + n, l->d->mac, 6); n += 6; memcpy(f + n, eth, 6); n += 6;
    f[n++] = 0; f[n++] = 0;
    memcpy(f + n, p, len - 12 + 6); n += len - 12 + 6;
    return send_locked(l, f, n, l->data_rate, 1);
}

/* EAPOL received over the encrypted link: group-key rekeys (and pairwise re-keys). */
static int handle_protected_eapol(wlan_link *l, uint8_t *e, int len) {
    if (len < 99) return 0;
    unsigned info = e[5] << 8 | e[6];
    int elen = 4 + (e[2] << 8 | e[3]);
    if (elen > len) return 0;
    if (info & EK_PAIRWISE) { LOG("AP started a pairwise re-key: reconnecting\n"); return -2; }
    if (!(info & EK_ACK) || !(info & EK_MIC) || wlan_verify_mic(e, elen, l->ptk)) return 0;
    if (memcmp(e + 9, l->replay, 8) <= 0) return 0;     /* replayed */
    memcpy(l->replay, e + 9, 8);
    if (extract_gtk(l, e, elen)) { LOG("group re-key: bad key data\n"); return 0; }
    uint8_t m[200];
    int mlen = build_key_msg(m, l->eapol_ver, 0x0002 | EK_MIC | EK_SECURE, l->replay, NULL, NULL, 0, l->ptk);
    uint8_t p[300]; memcpy(p, LLC_EAPOL, 8); memcpy(p + 8, m, mlen);
    send_ccmp(l, l->bssid, p, 8 + mlen, RATE_1M);
    LOG("Group key renewed (key %d)\n", l->gtkid);
    return 0;
}

int wlan_poll(wlan_link *l, uint8_t *eth, int *len, unsigned timeout_ms) {
    static uint8_t buf[RX_BUF]; uint8_t pt[2400];
    long until = wlan_now_ms() + timeout_ms;
    do {
        if (wlan_now_ms() - l->last_beacon_ms > 4000) { LOG("Beacons lost: reconnecting\n"); return -2; }
        rt_rx rx; int r = rt_recv(l->d, buf, &rx, 20);
        if (r < 0) return -1;
        if (r == 0) continue;
        if (rx.crc_err) { l->rx_crc++; continue; }
        if (rx.len < 28) continue;
        const uint8_t *g = rx.data; int flen = rx.len - 4;
        if (memcmp(g + 10, l->bssid, 6)) continue;          /* only from our AP */
        if (g[0] == 0x80) { l->last_beacon_ms = wlan_now_ms(); l->rssi = rx.rssi_dbm; continue; }
        if ((g[0] == 0xc0 || g[0] == 0xa0) && !memcmp(g + 4, l->d->mac, 6)) {
            LOG("AP sent %s (reason %u): reconnecting\n", g[0] == 0xc0 ? "deauth" : "disassoc", g[24] | g[25] << 8);
            return -2;
        }
        if ((g[0] & 0x0c) != 0x08 || (g[1] & 0x03) != 0x02) continue;  /* data, FromDS only */
        if (g[0] & 0x40) continue;                                    /* null-data */
        int group = g[4] & 1;
        if (!group && memcmp(g + 4, l->d->mac, 6)) continue;
        if (!memcmp(g + 16, l->d->mac, 6)) continue;                  /* our own broadcast echoed back */
        uint16_t seq = (uint16_t)(g[22] | g[23] << 8);
        if (!group && (g[1] & 0x08) && seq == l->last_rx_seq) { l->rx_dup++; continue; } /* link-level duplicate */
        if (!group) l->last_rx_seq = seq;
        int h = (g[0] & 0x80) ? 26 : 24, plen;
        const uint8_t *body;
        if ((g[1] & 0x40) && rx.hw_decrypted) {          /* the chip already decrypted it */
            if (!l->keys) continue;
            if (rx.hw_cipher_err) { l->rx_mic++; continue; }
            const uint8_t *iv = rx.iv;
            if (group && ((iv[3] >> 6) & 3) != l->gtkid) continue;
            uint64_t pn = (uint64_t)iv[0] | (uint64_t)iv[1] << 8 | (uint64_t)iv[4] << 16 | (uint64_t)iv[5] << 24 |
                          (uint64_t)iv[6] << 32 | (uint64_t)iv[7] << 40;
            uint64_t *last = group ? &l->rx_pn_gc : &l->rx_pn_uc;
            if (pn <= *last) { l->rx_replay++; continue; }
            *last = pn;
            /* Linux says the chip strips the CCMP header and MIC; accept either layout */
            body = g + h;
            if (memcmp(body, "\xaa\xaa\x03", 3) && flen >= h + 8 + 3 && !memcmp(g + h + 8, "\xaa\xaa\x03", 3)) body += 8;
            plen = flen - (int)(body - g);
        } else if (g[1] & 0x40) {
            if (!l->keys) continue;
            if (group && ((g[h+3] >> 6) & 3) != l->gtkid) continue;
            uint64_t pn;
            if (wlan_ccmp_decrypt(g, flen, group ? l->gtk : l->ptk + 32, pt, &plen, &pn)) { l->rx_mic++; continue; }
            uint64_t *last = group ? &l->rx_pn_gc : &l->rx_pn_uc;
            if (pn <= *last) { l->rx_replay++; continue; }            /* replay */
            *last = pn;
            body = pt;
        } else {
            if (l->rsn) {
                /* only EAPOL may arrive unencrypted on an RSN link (repeated 4-way 3/4) */
                if (flen - h >= 8 + 99 && !memcmp(g + h, LLC_EAPOL, 8) && !group && flen - h - 8 <= 600) {
                    /* Only a genuine message 3 (right MIC, same ANonce) may move the replay
                     * counter: a spoofed one could otherwise set it so high that every
                     * real group rekey is refused. */
                    uint8_t k[600]; int kn = flen - h - 8, elen;
                    memcpy(k, g + h + 8, kn);
                    elen = 4 + (k[2] << 8 | k[3]);
                    if ((k[6] & EK_INSTALL) && elen <= kn && !wlan_verify_mic(k, elen, l->ptk) &&
                        !memcmp(k + 17, l->anonce, 32) && memcmp(k + 9, l->replay, 8) > 0) {
                        uint8_t m[200]; memcpy(l->replay, k + 9, 8);
                        int mlen = build_key_msg(m, l->eapol_ver, 0x0002 | EK_PAIRWISE | EK_MIC | EK_SECURE, l->replay, NULL, NULL, 0, l->ptk);
                        send_eapol_plain(l, m, mlen);
                        LOG("Answered repeated 4-way message 3\n");
                    }
                }
                continue;
            }
            body = g + h; plen = flen - h;
        }
        if (plen < 8 || memcmp(body, "\xaa\xaa\x03\x00\x00", 5) || (body[5] != 0x00 && body[5] != 0xf8)) continue;
        if (body[6] == 0x88 && body[7] == 0x8e) {
            int rr = handle_protected_eapol(l, (uint8_t *)body + 8, plen - 8);
            if (rr) return rr;
            continue;
        }
        /* 802.3: dst = A1 (DA), src = A3 (SA), type, payload */
        if (plen - 6 + 12 > 1518) continue;
        memcpy(eth, g + 4, 6); memcpy(eth + 6, g + 16, 6);
        memcpy(eth + 12, body + 6, plen - 6);
        *len = 12 + plen - 6;
        return 1;
    } while (wlan_now_ms() < until);
    return 0;
}
