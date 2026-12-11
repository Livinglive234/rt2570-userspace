/* Passive 802.11b/g scan: hop channels, collect beacons and probe responses. */
#include "rt2570.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint8_t bssid[6]; char ssid[33]; int ch, rssi, frames;
    const char *sec;
} bss;

static bss list[128]; static int nbss;
static uint8_t my_mac[6]; static int probe_resp_to_me;

static int build_probe_req(uint8_t *f, int ch) {
    int n = 0;
    f[n++] = 0x40; f[n++] = 0; f[n++] = 0; f[n++] = 0;      /* FC, duration */
    memset(f + n, 0xff, 6); n += 6;                          /* DA */
    memcpy(f + n, my_mac, 6); n += 6;                        /* SA */
    memset(f + n, 0xff, 6); n += 6;                          /* BSSID */
    f[n++] = 0; f[n++] = 0;                                  /* seq (hw fills) */
    f[n++] = 0; f[n++] = 0;                                  /* wildcard SSID */
    static const uint8_t rates[] = {1,8,0x82,0x84,0x8b,0x96,0x0c,0x12,0x18,0x24};
    static const uint8_t xrates[] = {50,4,0x30,0x48,0x60,0x6c};
    memcpy(f + n, rates, sizeof rates); n += sizeof rates;
    memcpy(f + n, xrates, sizeof xrates); n += sizeof xrates;
    f[n++] = 3; f[n++] = 1; f[n++] = (uint8_t)ch;            /* DS parameter set */
    return n;
}

static long now_ms(void) {
    struct timespec t; timespec_get(&t, TIME_UTC);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}

static void parse_mgmt(const uint8_t *f, int len, int rx_ch, int rssi) {
    if (len < 36) return;
    uint8_t st = f[0];
    if (st != 0x80 && st != 0x50) return;               /* beacon / probe response */
    if (st == 0x50 && !memcmp(f + 4, my_mac, 6)) probe_resp_to_me++;
    const uint8_t *bssid = f + 16;
    uint16_t cap = f[34] | f[35] << 8;
    char ssid[33] = ""; int ch = rx_ch; int rsn = 0, wpa = 0;
    const uint8_t *ie = f + 36, *end = f + len - 4;    /* strip FCS */
    while (ie + 2 <= end && ie + 2 + ie[1] <= end) {
        uint8_t id = ie[0], l = ie[1];
        if (id == 0 && l <= 32) { memcpy(ssid, ie + 2, l); ssid[l] = 0; }
        else if (id == 3 && l == 1) ch = ie[2];
        else if (id == 48) rsn = 1;
        else if (id == 221 && l >= 4 && !memcmp(ie + 2, "\x00\x50\xf2\x01", 4)) wpa = 1;
        ie += 2 + l;
    }
    if (ch != rx_ch) return;  /* adjacent-channel bleed; count it on its own channel */
    for (int i = 0; i < 32 && ssid[i]; i++) if ((unsigned char)ssid[i] < 0x20) ssid[i] = '?';
    bss *b = NULL;
    for (int i = 0; i < nbss; i++) if (!memcmp(list[i].bssid, bssid, 6)) { b = &list[i]; break; }
    if (!b) {
        if (nbss == 128) return;
        b = &list[nbss++]; memset(b, 0, sizeof *b);
        memcpy(b->bssid, bssid, 6); b->rssi = -200;
    }
    if (ssid[0]) strcpy(b->ssid, ssid);
    b->ch = ch; b->frames++;
    if (rssi > b->rssi) b->rssi = rssi;
    b->sec = rsn ? "WPA2" : wpa ? "WPA" : (cap & 0x10) ? "WEP" : "open";
}

static int cmp(const void *a, const void *b) { return ((const bss*)b)->rssi - ((const bss*)a)->rssi; }

int main(int argc, char **argv) {
    int active = argc > 1 && !strcmp(argv[1], "-a");
    if (active) { argv++; argc--; }
    int dwell = argc > 1 ? atoi(argv[1]) : 200, maxch = argc > 2 ? atoi(argv[2]) : 13;
    rt2570 d; int r = rt_open(&d);
    if (r) { fprintf(stderr, "open failed (%d)\n", r); rt_close(&d); return 1; }
    printf("RT2570 rev %u, %s, RSSI offset %d\n", d.asic_rev & 0xf, rt_rf_name(d.rf), d.rssi_offset);
    if (rt_radio_on(&d)) { rt_close(&d); return 1; }
    rt_rx_enable(&d, 1);
    if (getenv("RT2570_ASYNC")) rt_async_start(&d);
    memcpy(my_mac, d.mac, 6);
    long tx_ok = 0, tx_fail = 0;

    static uint8_t buf[RX_BUF]; long total = 0, bad = 0;
    for (int ch = 1; ch <= maxch; ch++) {
        rt_set_channel(&d, ch);
        if (active) {
            uint8_t pr[64]; int n = build_probe_req(pr, ch);
            for (int k = 0; k < 2; k++) { if (rt_send(&d, pr, n, RATE_1M, 0)) tx_fail++; else tx_ok++; }
        }
        long until = now_ms() + dwell;
        while (now_ms() < until) {
            rt_rx rx;
            r = rt_recv(&d, buf, &rx, 50);
            if (r < 0) { fprintf(stderr, "bulk read error\n"); goto out; }
            if (r == 0) continue;
            total++;
            if (rx.crc_err) { bad++; continue; }
            parse_mgmt(rx.data, rx.len, ch, rx.rssi_dbm);
        }
    }
out:
    rt_radio_off(&d);
    rt_close(&d);
    qsort(list, nbss, sizeof *list, cmp);
    printf("\n%-32s  %-17s  %3s  %5s  %-5s  %s\n", "SSID", "BSSID", "CH", "dBm", "SEC", "frames");
    for (int i = 0; i < nbss; i++) {
        bss *b = &list[i];
        printf("%-32s  %02x:%02x:%02x:%02x:%02x:%02x  %3d  %5d  %-5s  %d\n",
               b->ssid[0] ? b->ssid : "<hidden>", b->bssid[0], b->bssid[1], b->bssid[2],
               b->bssid[3], b->bssid[4], b->bssid[5], b->ch, b->rssi, b->sec, b->frames);
    }
    printf("\n%d networks, %ld frames received (%ld with errors)\n", nbss, total, bad);
    if (active) printf("TX: %ld probe requests sent, %ld failed; %d probe responses addressed to us\n",
                       tx_ok, tx_fail, probe_resp_to_me);
    return 0;
}
