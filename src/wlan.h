/* 802.11 station link layer on top of the RT2570 hardware layer:
 * find/authenticate/associate, WPA2-PSK (CCMP) 4-way + group-key handshakes,
 * and an Ethernet-frame data path (802.3 <-> 802.11 + LLC/SNAP, CCMP). */
#pragma once
#include <stdint.h>
#include "rt2570.h"

typedef struct {
    rt2570 *d;
    char ssid[33];
    uint8_t pmk[32]; int have_pmk;
    int verbose;
    int data_rate;                 /* RATE_* for data frames */
    int opt_shortpre;              /* use short preamble if the AP allows it */
    int opt_hwcrypt;               /* let the chip do CCMP */

    /* BSS */
    int ch, rsn; uint8_t bssid[6]; uint16_t cap, basic; uint8_t rates[16]; int nrates;
    int rssi; long last_beacon_ms;

    /* keys */
    int keys;                      /* 1 once PTK/GTK installed */
    uint8_t ptk[48];               /* KCK | KEK | TK */
    uint8_t gtk[16]; int gtkid;
    uint8_t eapol_ver, replay[8];
    uint64_t tx_pn, rx_pn_uc, rx_pn_gc;
    uint16_t last_rx_seq;
    unsigned long rx_crc, rx_dup, rx_replay, rx_mic;   /* receive-loss counters */
} wlan_link;

typedef struct { char ssid[33]; uint8_t bssid[6]; int ch, rssi, rsn; } wlan_bss;

long wlan_now_ms(void);
/* Passive scan of channels 1-13 (dwell_ms each). Strongest BSS per SSID, sorted by signal. */
int  wlan_scan(rt2570 *d, wlan_bss *out, int max, unsigned dwell_ms);
void wlan_rand(uint8_t *b, unsigned n);

/* Scan, authenticate, associate and (if RSN) run the 4-way handshake. 0 = connected. */
int  wlan_join(wlan_link *l);
void wlan_leave(wlan_link *l);

/* Send one Ethernet frame (dst[6] src[6] type[2] payload). 0 = queued to radio. */
int  wlan_send_eth(wlan_link *l, const uint8_t *eth, int len);

/* Service the radio for up to timeout_ms. Returns 1 with an Ethernet frame in eth/len,
 * 0 if nothing for the host, -1 on USB error, -2 if the link was lost (reconnect). */
int  wlan_poll(wlan_link *l, uint8_t *eth, int *len, unsigned timeout_ms);

/* Decrypt a CCMP-protected 802.11 frame g (len without FCS) with a 16-byte TK.
 * pt gets the plaintext body; *pn the packet number. 0 = MIC verified. */
int  wlan_ccmp_decrypt(const uint8_t *g, int len, const uint8_t key[16], uint8_t *pt, int *ptlen, uint64_t *pn);
