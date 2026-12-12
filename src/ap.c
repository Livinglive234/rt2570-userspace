#include "ap.h"
#include "wlan.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
static CRITICAL_SECTION mu; static int mu_init;
static void lock(void)   { if (!mu_init) { InitializeCriticalSection(&mu); mu_init = 1; } EnterCriticalSection(&mu); }
static void unlock(void) { LeaveCriticalSection(&mu); }
#else
#include <pthread.h>
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static void lock(void)   { pthread_mutex_lock(&mu); }
static void unlock(void) { pthread_mutex_unlock(&mu); }
#endif

#define LOG(...) do { if (a->verbose) { printf(__VA_ARGS__); fflush(stdout); } } while (0)
#define MACF "%02x:%02x:%02x:%02x:%02x:%02x"
#define MACA(m) (m)[0], (m)[1], (m)[2], (m)[3], (m)[4], (m)[5]

static const uint8_t LLC_EAPOL[8] = {0xaa,0xaa,0x03,0x00,0x00,0x00,0x88,0x8e};
static const uint8_t RSN_IE[] = { 48, 20, 1, 0,
    0x00,0x0f,0xac,4, 1,0, 0x00,0x0f,0xac,4, 1,0, 0x00,0x0f,0xac,2, 0,0 };
static const uint8_t BCAST[6] = {0xff,0xff,0xff,0xff,0xff,0xff};

#define EK_PAIRWISE 0x0008
#define EK_INSTALL  0x0040
#define EK_ACK      0x0080
#define EK_MIC      0x0100
#define EK_SECURE   0x0200
#define EK_ENCDATA  0x1000

#define BEACON_MS 102                  /* 100 TU */
#define IDLE_MS   300000               /* drop clients silent for 5 minutes */

static void hdr(uint8_t *f, uint8_t fc0, uint8_t fc1, const uint8_t *a1, const uint8_t *a2, const uint8_t *a3) {
    f[0] = fc0; f[1] = fc1; f[2] = 0; f[3] = 0;     /* duration: the chip fills it */
    memcpy(f + 4, a1, 6); memcpy(f + 10, a2, 6); memcpy(f + 16, a3, 6);
    f[22] = f[23] = 0;
}

static int rate_for(ap_t *a, ap_sta *s) {
    if (a->rate_override) return (!s->ofdm && a->rate_override != RATE_1M && a->rate_override != RATE_2M &&
                                  a->rate_override != RATE_5M5 && a->rate_override != RATE_11M) ? RATE_11M : a->rate_override;
    if (!s->ofdm) return s->rssi >= -80 ? RATE_11M : s->rssi >= -85 ? RATE_5M5 : RATE_2M;
    return s->rssi >= -65 ? RATE_54M : s->rssi >= -70 ? RATE_36M : s->rssi >= -75 ? RATE_24M :
           s->rssi >= -80 ? RATE_11M : s->rssi >= -85 ? RATE_5M5 : RATE_1M;
}

/* ---------- beacon / probe response body (after the 24-byte header) ---------- */
static int bss_body(ap_t *a, uint8_t *b, int beacon) {
    int n = 0;
    uint64_t ts = (uint64_t)(wlan_now_ms() - a->start_ms) * 1000;
    for (int i = 0; i < 8; i++) b[n++] = (uint8_t)(ts >> (8 * i));
    b[n++] = 100; b[n++] = 0;                                   /* beacon interval, TU */
    uint16_t cap = 0x0001 | 0x0020 | (a->rsn ? 0x0010 : 0);     /* ESS, short preamble allowed, privacy */
    b[n++] = (uint8_t)cap; b[n++] = cap >> 8;
    size_t sl = strlen(a->ssid);
    b[n++] = 0; b[n++] = (uint8_t)sl; memcpy(b + n, a->ssid, sl); n += (int)sl;
    static const uint8_t rates[] = {1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};
    memcpy(b + n, rates, sizeof rates); n += sizeof rates;
    b[n++] = 3; b[n++] = 1; b[n++] = (uint8_t)a->ch;
    if (beacon) {                                               /* TIM: DTIM every beacon */
        uint8_t bm[2] = {0, 0};
        for (int i = 0; i < AP_MAX_STA; i++)
            if (a->sta[i].state >= 2 && a->sta[i].psq_n) { int aid = a->sta[i].aid; bm[aid / 8] |= 1 << (aid % 8); }
        b[n++] = 5; b[n++] = 5; b[n++] = 0; b[n++] = 1;
        b[n++] = a->mcq_n ? 1 : 0; b[n++] = bm[0]; b[n++] = bm[1];
    }
    b[n++] = 42; b[n++] = 1; b[n++] = 0;                        /* ERP: no protection */
    static const uint8_t xrates[] = {50, 4, 0x30, 0x48, 0x60, 0x6c};
    memcpy(b + n, xrates, sizeof xrates); n += sizeof xrates;
    if (a->rsn) { memcpy(b + n, RSN_IE, sizeof RSN_IE); n += sizeof RSN_IE; }
    return n;
}

static void send_beacon(ap_t *a) {
    uint8_t f[300];
    hdr(f, 0x80, 0, BCAST, a->d->mac, a->d->mac);
    int n = 24 + bss_body(a, f + 24, 1);
    rt_send(a->d, f, n, RATE_1M, 0);
    for (int i = 0; i < a->mcq_n; i++) {                        /* held broadcasts go right after the DTIM beacon */
        if (i < a->mcq_n - 1) a->mcq[i].f[1] |= 0x20;           /* More Data */
        rt_send(a->d, a->mcq[i].f, a->mcq[i].len, RATE_11M, 0);
    }
    a->mcq_n = 0;
}

static void send_mgmt(ap_t *a, uint8_t fc0, const uint8_t *da, const uint8_t *body, int blen) {
    uint8_t f[400];
    hdr(f, fc0, 0, da, a->d->mac, a->d->mac);
    memcpy(f + 24, body, blen);
    rt_send(a->d, f, 24 + blen, RATE_1M, !(da[0] & 1));
}

static void deauth(ap_t *a, const uint8_t *da, uint16_t reason) {
    uint8_t b[2] = { (uint8_t)reason, reason >> 8 };
    send_mgmt(a, 0xc0, da, b, 2);
}

static ap_sta *find(ap_t *a, const uint8_t *mac) {
    for (int i = 0; i < AP_MAX_STA; i++) if (a->sta[i].state && !memcmp(a->sta[i].mac, mac, 6)) return &a->sta[i];
    return NULL;
}

static void drop_sta(ap_t *a, ap_sta *s, const char *why) {
    if (s->state >= 2) LOG("Client " MACF " left (%s)\n", MACA(s->mac), why);
    free(s->psq);
    memset(s, 0, sizeof *s);
}

/* ---------- per-device policy ---------- */
static ap_policy *pol(ap_t *a, const uint8_t *mac, int create) {
    ap_policy *fr = NULL;
    for (int i = 0; i < AP_MAX_POLICY; i++) {
        if (a->pol[i].used && !memcmp(a->pol[i].mac, mac, 6)) return &a->pol[i];
        if (!a->pol[i].used && !fr) fr = &a->pol[i];
    }
    if (!create || !fr) return NULL;
    memset(fr, 0, sizeof *fr); memcpy(fr->mac, mac, 6); fr->used = 1;
    return fr;
}

/* Token bucket: may `bytes` pass in this direction now? Bursts up to 1/4 s worth. */
static int within_limit(ap_t *a, const uint8_t *mac, int bytes, int up) {
    ap_policy *p = pol(a, mac, 0);
    if (!p || !p->limit_kbps) return 1;
    long now = wlan_now_ms();
    double rate = p->limit_kbps * 1000.0 / 8 / 1000;             /* bytes per ms */
    double cap = rate * 250; if (cap < 3000) cap = 3000;
    double dt = (double)(now - p->tok_ms); p->tok_ms = now;
    p->tok_up += dt * rate; if (p->tok_up > cap) p->tok_up = cap;
    p->tok_down += dt * rate; if (p->tok_down > cap) p->tok_down = cap;
    double *t = up ? &p->tok_up : &p->tok_down;
    if (*t < bytes) { a->rate_drops++; return 0; }
    *t -= bytes;
    return 1;
}

/* ---------- CCMP ---------- */
/* f holds the 802.11 header (hlen bytes); writes CCMP header, ciphertext and MIC. Returns frame length. */
static int seal(uint8_t *f, int hlen, const uint8_t *pl, int plen, const uint8_t key[16], uint64_t pn, int keyid) {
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

/* ---------- EAPOL (authenticator side) ---------- */
static int key_msg(uint8_t *e, uint16_t info, ap_sta *s, const uint8_t *nonce, const uint8_t *rsc,
                   const uint8_t *data, int dlen, const uint8_t *kck) {
    int body = 95 + dlen;
    memset(e, 0, 4 + body);
    e[0] = 2; e[1] = 3; e[2] = (uint8_t)(body >> 8); e[3] = (uint8_t)body;
    e[4] = 2; e[5] = info >> 8; e[6] = (uint8_t)info;
    e[8] = 16;                                                  /* key length: CCMP */
    for (int i = 0; i < 8; i++) e[9 + i] = (uint8_t)(s->replay >> (8 * (7 - i)));
    if (nonce) memcpy(e + 17, nonce, 32);
    if (rsc) memcpy(e + 65, rsc, 8);
    e[97] = (uint8_t)(dlen >> 8); e[98] = (uint8_t)dlen;
    if (dlen) memcpy(e + 99, data, dlen);
    if (kck) { uint8_t mic[20]; hmac_sha1(kck, 16, e, 4 + body, mic); memcpy(e + 81, mic, 16); }
    return 4 + body;
}

static void send_eapol(ap_t *a, ap_sta *s, const uint8_t *e, int elen) {
    uint8_t f[600];
    hdr(f, 0x08, 0x02, s->mac, a->d->mac, a->d->mac);
    memcpy(f + 24, LLC_EAPOL, 8); memcpy(f + 32, e, elen);
    rt_send(a->d, f, 32 + elen, RATE_1M, 1);
}

static void send_m1(ap_t *a, ap_sta *s) {
    uint8_t e[200];
    s->replay++;
    int n = key_msg(e, 0x0002 | EK_PAIRWISE | EK_ACK, s, s->anonce, NULL, NULL, 0, NULL);
    send_eapol(a, s, e, n);
    s->hs_step = 1; s->hs_time = wlan_now_ms();
}

static void send_m3(ap_t *a, ap_sta *s) {
    uint8_t kd[64], wrapped[72], e[300], rsc[8];
    int n = 0;
    memcpy(kd, RSN_IE, sizeof RSN_IE); n = sizeof RSN_IE;
    kd[n++] = 0xdd; kd[n++] = 22; kd[n++] = 0x00; kd[n++] = 0x0f; kd[n++] = 0xac; kd[n++] = 0x01;
    kd[n++] = (uint8_t)(a->gtkid & 3); kd[n++] = 0;
    memcpy(kd + n, a->gtk, 16); n += 16;
    if (n % 8) { kd[n++] = 0xdd; while (n % 8) kd[n++] = 0; }
    aes_wrap(s->ptk + 16, kd, n, wrapped);
    for (int i = 0; i < 8; i++) rsc[i] = (uint8_t)(a->gtk_pn >> (8 * i));
    s->replay++;
    int len = key_msg(e, 0x0002 | EK_PAIRWISE | EK_INSTALL | EK_ACK | EK_MIC | EK_SECURE | EK_ENCDATA,
                      s, s->anonce, rsc, wrapped, n + 8, s->ptk);
    send_eapol(a, s, e, len);
    s->hs_step = 3; s->hs_time = wlan_now_ms();
    memset(kd, 0, sizeof kd);
}

static int check_mic(uint8_t *e, int len, const uint8_t *kck) {
    uint8_t got[16], mic[20];
    memcpy(got, e + 81, 16); memset(e + 81, 0, 16);
    hmac_sha1(kck, 16, e, len, mic);
    memcpy(e + 81, got, 16);
    return memcmp(got, mic, 16) ? -1 : 0;
}

static void on_eapol(ap_t *a, ap_sta *s, uint8_t *e, int len) {
    if (len < 99) return;
    int elen = 4 + (e[2] << 8 | e[3]);
    if (elen > len) return;
    unsigned info = e[5] << 8 | e[6];
    uint64_t rc = 0; for (int i = 0; i < 8; i++) rc = rc << 8 | e[9 + i];
    if (!(info & EK_MIC) || (info & EK_ACK) || rc != s->replay) return;
    if (s->hs_step == 1) {                                      /* message 2 */
        uint8_t data[76], ptk[48];
        int c = memcmp(a->d->mac, s->mac, 6) < 0;
        memcpy(data, c ? a->d->mac : s->mac, 6); memcpy(data + 6, c ? s->mac : a->d->mac, 6);
        c = memcmp(s->anonce, e + 17, 32) < 0;
        memcpy(data + 12, c ? s->anonce : e + 17, 32); memcpy(data + 44, c ? e + 17 : s->anonce, 32);
        prf_sha1(a->pmk, 32, "Pairwise key expansion", data, 76, ptk, 48);
        if (check_mic(e, elen, ptk)) { LOG("Client " MACF ": wrong password\n", MACA(s->mac)); deauth(a, s->mac, 15); drop_sta(a, s, "wrong password"); return; }
        memcpy(s->ptk, ptk, 48); memset(ptk, 0, sizeof ptk);
        s->hs_tries = 1; send_m3(a, s);
    } else if (s->hs_step == 3) {                               /* message 4 */
        if (check_mic(e, elen, s->ptk)) return;
        s->hs_step = 0; s->state = 3; s->tx_pn = 1; s->rx_pn = 0;
        LOG("Client " MACF " connected (WPA2)\n", MACA(s->mac));
    }
}

/* ---------- management frames ---------- */
static void on_mgmt(ap_t *a, const uint8_t *g, int flen, int rssi) {
    const uint8_t *sa = g + 10;
    uint8_t st = g[0] & 0xf0;
    if (st != 0x40 && memcmp(g + 16, a->d->mac, 6)) return;    /* not for our BSS */
    ap_sta *s = find(a, sa);
    if (s) { s->last_seen = wlan_now_ms(); s->rssi = rssi; }

    if (st == 0x40) {                                           /* probe request */
        const uint8_t *ie = g + 24, *end = g + flen;
        int ok = 0;
        while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
            if (ie[0] == 0) ok = ie[1] == 0 || (ie[1] == strlen(a->ssid) && !memcmp(ie + 2, a->ssid, ie[1]));
            ie += 2 + ie[1];
        }
        if (!ok) return;
        uint8_t b[300]; int n = bss_body(a, b, 0);
        send_mgmt(a, 0x50, sa, b, n);
    } else if (st == 0xb0) {                                    /* authentication */
        if (flen < 30 || (g[24] | g[25] << 8) != 0 || (g[26] | g[27] << 8) != 1) return;
        uint16_t status = 0;
        ap_policy *pp = pol(a, sa, 0);
        if (pp && pp->blocked) {
            uint8_t b[6] = {0, 0, 2, 0, 1, 0};                  /* unspecified failure */
            send_mgmt(a, 0xb0, sa, b, 6);
            return;
        }
        if (!s) {
            for (int i = 0; i < AP_MAX_STA && !s; i++) if (!a->sta[i].state) s = &a->sta[i];
            if (!s) status = 17;                                /* AP full */
        } else drop_sta(a, s, "re-authenticating");
        if (s) {
            memset(s, 0, sizeof *s);
            memcpy(s->mac, sa, 6); s->state = 1; s->aid = (uint16_t)(s - a->sta + 1);
            s->rssi = rssi; s->last_seen = wlan_now_ms(); s->last_seq = 0xffff;
        }
        uint8_t b[6] = {0, 0, 2, 0, (uint8_t)status, 0};
        send_mgmt(a, 0xb0, sa, b, 6);
    } else if (st == 0x00 || st == 0x20) {                      /* (re)association request */
        if (!s) { deauth(a, sa, 6); return; }
        const uint8_t *ie = g + 24 + (st == 0x20 ? 10 : 4), *end = g + flen;
        int ssid_ok = 0, rsn = 0, ofdm = 0;
        while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
            if (ie[0] == 0) ssid_ok = ie[1] == strlen(a->ssid) && !memcmp(ie + 2, a->ssid, ie[1]);
            if (ie[0] == 1 || ie[0] == 50)
                for (int i = 0; i < ie[1]; i++) { uint8_t r = ie[2 + i] & 0x7f; if (r != 2 && r != 4 && r != 11 && r != 22) ofdm = 1; }
            if (ie[0] == 48 && ie[1] >= 20 && !memcmp(ie + 2, RSN_IE + 2, 18)) rsn = 1;
            ie += 2 + ie[1];
        }
        uint16_t status = !ssid_ok ? 1 : (a->rsn && !rsn) ? 43 : 0;   /* 43: invalid AKMP/cipher */
        uint8_t b[64]; int n = 0;
        uint16_t cap = 0x0001 | 0x0020 | (a->rsn ? 0x0010 : 0);
        b[n++] = (uint8_t)cap; b[n++] = cap >> 8; b[n++] = (uint8_t)status; b[n++] = 0;
        b[n++] = (uint8_t)s->aid; b[n++] = 0xc0;
        static const uint8_t rates[] = {1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 50, 4, 0x30, 0x48, 0x60, 0x6c};
        memcpy(b + n, rates, sizeof rates); n += sizeof rates;
        send_mgmt(a, st == 0x20 ? 0x30 : 0x10, sa, b, n);
        if (status) { drop_sta(a, s, "association refused"); return; }
        s->ofdm = ofdm; s->state = 2; s->ps = 0; s->psq_n = 0;
        LOG("Client " MACF " associated (AID %u, signal %d dBm)\n", MACA(sa), s->aid, rssi);
        if (a->rsn) { wlan_rand(s->anonce, 32); s->replay = 0; s->hs_tries = 1; send_m1(a, s); }
        else { s->state = 3; LOG("Client " MACF " connected (open)\n", MACA(sa)); }
    } else if (st == 0xa0 || st == 0xc0) {                      /* disassociation / deauthentication */
        if (s && !memcmp(g + 4, a->d->mac, 6)) drop_sta(a, s, st == 0xc0 ? "deauthenticated" : "disassociated");
    }
}

/* ---------- power save ---------- */
static void tx_now(ap_t *a, ap_sta *s, const uint8_t *f, int n) { rt_send(a->d, f, n, rate_for(a, s), 1); s->tx_bytes += n; }

static void ps_flush(ap_t *a, ap_sta *s) {
    for (int i = 0; i < s->psq_n; i++) tx_now(a, s, s->psq[i].f, s->psq[i].len);
    s->psq_n = 0;
}

static void tx_unicast(ap_t *a, ap_sta *s, const uint8_t *f, int n) {
    if (!s->ps) { tx_now(a, s, f, n); return; }
    if (!s->psq) s->psq = calloc(AP_PSQ, sizeof(ap_frame));
    if (!s->psq || n > (int)sizeof s->psq[0].f) return;
    if (s->psq_n == AP_PSQ) { memmove(s->psq, s->psq + 1, sizeof(ap_frame) * (AP_PSQ - 1)); s->psq_n--; }
    s->psq[s->psq_n].len = n; memcpy(s->psq[s->psq_n].f, f, n); s->psq_n++;
}

static int anyone_dozing(ap_t *a) {
    for (int i = 0; i < AP_MAX_STA; i++) if (a->sta[i].state >= 2 && a->sta[i].ps) return 1;
    return 0;
}

static void tx_group(ap_t *a, const uint8_t *f, int n) {
    if (!anyone_dozing(a)) { rt_send(a->d, f, n, RATE_11M, 0); return; }
    if (!a->mcq) a->mcq = calloc(AP_PSQ, sizeof(ap_frame));
    if (!a->mcq || a->mcq_n == AP_PSQ || n > (int)sizeof a->mcq[0].f) return;
    a->mcq[a->mcq_n].len = n; memcpy(a->mcq[a->mcq_n].f, f, n); a->mcq_n++;
}

/* Build and send a data frame from the AP: payload is LLC+ethertype+data. */
static void send_data(ap_t *a, const uint8_t *da, const uint8_t *sa, const uint8_t *pl, int plen) {
    uint8_t f[1700]; int group = da[0] & 1;
    ap_sta *s = group ? NULL : find(a, da);
    if (!group && (!s || s->state < 3)) return;
    if (!group && !within_limit(a, da, plen, 0)) return;
    if (group && !ap_clients(a)) return;
    hdr(f, 0x08, 0x02 | (a->rsn ? 0x40 : 0), da, a->d->mac, sa);
    int n;
    if (a->rsn) n = seal(f, 24, pl, plen, group ? a->gtk : s->ptk + 32, group ? a->gtk_pn++ : s->tx_pn++, group ? a->gtkid : 0);
    else { memcpy(f + 24, pl, plen); n = 24 + plen; }
    if (group) tx_group(a, f, n); else tx_unicast(a, s, f, n);
}

/* ---------- public ---------- */
int ap_clients(ap_t *a) {
    int n = 0;
    for (int i = 0; i < AP_MAX_STA; i++) if (a->sta[i].state == 3) n++;
    return n;
}

void ap_kick(ap_t *a, const uint8_t mac[6]) {
    lock();
    ap_sta *s = find(a, mac);
    if (s) { deauth(a, mac, 2); drop_sta(a, s, "disconnected from the menu"); }
    unlock();
}
void ap_block(ap_t *a, const uint8_t mac[6], int on) {
    lock();
    ap_policy *p = pol(a, mac, on);
    if (p) { p->blocked = on; if (!on && !p->limit_kbps) p->used = 0; }
    ap_sta *s = on ? find(a, mac) : NULL;
    if (s) { deauth(a, mac, 2); drop_sta(a, s, "blocked"); }
    unlock();
}
void ap_limit(ap_t *a, const uint8_t mac[6], int kbps) {
    lock();
    ap_policy *p = pol(a, mac, kbps > 0);
    if (p) { p->limit_kbps = kbps > 0 ? kbps : 0; p->tok_up = p->tok_down = 0; p->tok_ms = wlan_now_ms();
             if (!kbps && !p->blocked) p->used = 0; }
    unlock();
}
ap_policy *ap_policy_of(ap_t *a, const uint8_t mac[6]) { return pol(a, mac, 0); }

int ap_start(ap_t *a) {
    lock();
    for (int i = 0; i < AP_MAX_STA; i++) { free(a->sta[i].psq); memset(&a->sta[i], 0, sizeof a->sta[i]); }
    free(a->mcq); a->mcq = NULL; a->mcq_n = 0;
    rt_set_keys(a->d, NULL, NULL, 0);
    a->d->short_pre = 0;
    rt_set_channel(a->d, a->ch);
    rt_rx_enable(a->d, 0);
    rt_config_ap(a->d, 1, 0);
    if (a->rsn) { wlan_rand(a->gtk, 16); a->gtkid = 1; a->gtk_pn = 1; }
    a->start_ms = wlan_now_ms(); a->next_beacon = a->start_ms;
    a->rx_mic = a->rx_replay = a->rx_dup = 0;
    unlock();
    LOG("Access point \"%s\" on channel %d (%s)\n", a->ssid, a->ch, a->rsn ? "WPA2" : "open");
    return 0;
}

void ap_stop(ap_t *a) {
    lock();
    deauth(a, BCAST, 3);
    for (int i = 0; i < AP_MAX_STA; i++) { free(a->sta[i].psq); memset(&a->sta[i], 0, sizeof a->sta[i]); }
    free(a->mcq); a->mcq = NULL; a->mcq_n = 0;
    memset(a->gtk, 0, sizeof a->gtk);
    rt_config_ap(a->d, 0, 0);
    unlock();
}

int ap_send_eth(ap_t *a, const uint8_t *eth, int len) {
    if (len < 14 || len > 1518) return -1;
    uint8_t p[1600];
    memcpy(p, "\xaa\xaa\x03\x00\x00\x00", 6);
    memcpy(p + 6, eth + 12, len - 12);
    lock(); send_data(a, eth, eth + 6, p, len - 12 + 6); unlock();
    return 0;
}

static void housekeeping(ap_t *a) {
    long now = wlan_now_ms();
    if (now >= a->next_beacon) {
        send_beacon(a);
        a->next_beacon += BEACON_MS;
        if (a->next_beacon < now) a->next_beacon = now + BEACON_MS;   /* fell behind: don't burst */
    }
    for (int i = 0; i < AP_MAX_STA; i++) {
        ap_sta *s = &a->sta[i];
        if (!s->state) continue;
        if (now - s->last_seen > IDLE_MS || (s->state == 1 && now - s->last_seen > 10000)) {
            deauth(a, s->mac, 4); drop_sta(a, s, "inactive"); continue;
        }
        if (s->hs_step && now - s->hs_time > 1000) {
            if (++s->hs_tries > 4) { deauth(a, s->mac, 15); drop_sta(a, s, "handshake timed out"); continue; }
            if (s->hs_step == 1) send_m1(a, s); else send_m3(a, s);
        }
    }
}

int ap_poll(ap_t *a, uint8_t *eth, int *len, unsigned timeout_ms) {
    static uint8_t buf[RX_BUF]; uint8_t pt[2400];
    long until = wlan_now_ms() + timeout_ms;
    do {
        lock(); housekeeping(a); unlock();
        long wait = a->next_beacon - wlan_now_ms();
        if (wait < 1) wait = 1;
        if (wait > 20) wait = 20;
        rt_rx rx; int r = rt_recv(a->d, buf, &rx, (unsigned)wait);
        if (r < 0) return -1;
        if (r == 0 || rx.crc_err || rx.len < 28) continue;
        const uint8_t *g = rx.data; int flen = rx.len - 4;
        lock();
        if ((g[0] & 0x0c) == 0x00) { on_mgmt(a, g, flen, rx.rssi_dbm); unlock(); continue; }
        if ((g[0] & 0x0c) != 0x08 || (g[1] & 0x03) != 0x01 || memcmp(g + 4, a->d->mac, 6)) { unlock(); continue; }
        ap_sta *s = find(a, g + 10);
        if (!s || s->state < 2) { deauth(a, g + 10, 7); unlock(); continue; }   /* class 3 frame from a stranger */
        s->last_seen = wlan_now_ms(); s->rssi = rx.rssi_dbm;
        int ps = (g[1] & 0x10) != 0;
        if (s->ps && !ps) { s->ps = 0; ps_flush(a, s); }
        s->ps = ps;
        if (g[0] & 0x40) { unlock(); continue; }                /* null data: power-save signalling only */
        uint16_t seq = (uint16_t)(g[22] | g[23] << 8);
        if ((g[1] & 0x08) && seq == s->last_seq) { a->rx_dup++; unlock(); continue; }
        s->last_seq = seq;
        int h = (g[0] & 0x80) ? 26 : 24, plen;
        const uint8_t *body;
        if (g[1] & 0x40) {
            uint64_t pn;
            if (s->state < 3 || !a->rsn) { unlock(); continue; }
            if (wlan_ccmp_decrypt(g, flen, s->ptk + 32, pt, &plen, &pn)) { a->rx_mic++; unlock(); continue; }
            if (pn <= s->rx_pn) { a->rx_replay++; unlock(); continue; }
            s->rx_pn = pn; body = pt;
        } else {
            body = g + h; plen = flen - h;
            if (a->rsn) {                                       /* only the handshake travels in the clear */
                if (plen >= 8 + 99 && !memcmp(body, LLC_EAPOL, 8)) on_eapol(a, s, (uint8_t *)body + 8, plen - 8);
                unlock(); continue;
            }
        }
        if (plen < 8 || memcmp(body, "\xaa\xaa\x03\x00\x00", 5) || (body[5] != 0x00 && body[5] != 0xf8) ||
            (body[6] == 0x88 && body[7] == 0x8e) || plen - 6 + 12 > 1518) { unlock(); continue; }
        if (!within_limit(a, s->mac, plen, 1)) { unlock(); continue; }
        s->rx_bytes += plen;
        const uint8_t *da = g + 16, *sa = g + 10;
        ap_sta *peer = (da[0] & 1) ? NULL : find(a, da);
        if (da[0] & 1) send_data(a, da, sa, body, plen);       /* broadcasts also go to the other clients */
        else if (peer) { send_data(a, da, sa, body, plen); unlock(); continue; }   /* client to client */
        unlock();
        memcpy(eth, da, 6); memcpy(eth + 6, sa, 6);
        memcpy(eth + 12, body + 6, plen - 6);
        *len = 12 + plen - 6;
        return 1;
    } while (wlan_now_ms() < until);
    return 0;
}
