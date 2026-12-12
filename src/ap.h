/* 802.11 access point on top of the RT2570 hardware layer: software beacons,
 * probe/auth/association handling, a WPA2-PSK (CCMP) authenticator, simple power-save
 * buffering, and an Ethernet-frame data path. Encryption is done in software (the
 * chip's key table has no per-client pairwise slots). */
#pragma once
#include <stdint.h>
#include "rt2570.h"

#define AP_MAX_STA 8
#define AP_PSQ 24                       /* frames buffered per dozing client */

typedef struct { int len; uint8_t f[1600]; } ap_frame;

typedef struct {
    int state;                          /* 0 free, 1 authenticated, 2 associated, 3 keys installed */
    uint8_t mac[6]; uint16_t aid;
    int rssi; long last_seen;
    int ps;                             /* client is dozing (power management bit) */
    ap_frame *psq; int psq_n;
    uint8_t anonce[32], ptk[48];
    uint64_t replay; int hs_step, hs_tries; long hs_time;
    uint64_t tx_pn, rx_pn; uint16_t last_seq;
    int ofdm;                           /* advertised OFDM rates */
    unsigned long rx_bytes, tx_bytes;
} ap_sta;

typedef struct {                        /* per-device policy, kept across reconnects */
    uint8_t mac[6]; int used;
    int blocked;
    int limit_kbps;                     /* 0 = unlimited, applies to each direction */
    double tok_up, tok_down; long tok_ms;
} ap_policy;
#define AP_MAX_POLICY 32

typedef struct {
    rt2570 *d;
    char ssid[33]; int ch;
    int rsn; uint8_t pmk[32];
    int verbose;
    int rate_override;                  /* 0 = per-client from signal */
    ap_sta sta[AP_MAX_STA];
    uint8_t gtk[16]; int gtkid; uint64_t gtk_pn;
    long start_ms, next_beacon;
    ap_frame *mcq; int mcq_n;           /* broadcasts held for after the beacon while anyone dozes */
    unsigned long rx_mic, rx_replay, rx_dup, rate_drops;
    ap_policy pol[AP_MAX_POLICY];
} ap_t;

int  ap_start(ap_t *a);                 /* sets the chip up and starts beaconing */
void ap_stop(ap_t *a);                  /* deauthenticates everyone */
/* Send one Ethernet frame to the clients (unicast to one, or broadcast). 0 = sent/queued. */
int  ap_send_eth(ap_t *a, const uint8_t *eth, int len);
/* Service the radio for up to timeout_ms. 1 = Ethernet frame for the host in eth/len,
 * 0 = nothing, -1 = USB error. */
int  ap_poll(ap_t *a, uint8_t *eth, int *len, unsigned timeout_ms);
int  ap_clients(ap_t *a);               /* clients with keys installed (or associated on an open AP) */
/* Device controls (mac as 6 bytes). kick: deauthenticate now (it may rejoin);
 * block: kick and refuse it until unblocked; limit: kb/s each way, 0 = none. */
void ap_kick(ap_t *a, const uint8_t mac[6]);
void ap_block(ap_t *a, const uint8_t mac[6], int on);
void ap_limit(ap_t *a, const uint8_t mac[6], int kbps);
ap_policy *ap_policy_of(ap_t *a, const uint8_t mac[6]);   /* NULL if none */
