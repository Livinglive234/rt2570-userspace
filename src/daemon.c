/* rt2570d SSID — keep the WUSB54G connected to SSID and expose it to the OS as an
 * Ethernet interface (macOS feth100, Linux rt2570wlan0). Needs root. Ctrl-C to stop. */
#include "rt2570.h"
#include "wlan.h"
#include "netif.h"
#include "crypto.h"
#include "passphrase.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <unistd.h>

static volatile int running = 1, link_up = 0;
static wlan_link L; static netif N;
static unsigned long tx_frames, rx_frames;

static void on_signal(int s) {
    (void)s;
    if (!running) _exit(130);                   /* second Ctrl-C: leave immediately */
    running = 0;
}

static void *host_to_air(void *arg) {
    (void)arg; uint8_t f[2048];
    while (running) {
        int n = netif_read(&N, f, sizeof f);
        if (n < 0) break;
        if (n == 0) continue;
        if (link_up && wlan_send_eth(&L, f, n) == 0) tx_frames++;
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: sudo rt2570d SSID\n"); return 2; }
    if (geteuid() != 0) { fprintf(stderr, "rt2570d needs root (it creates a network interface): run with sudo\n"); return 2; }
    memset(&L, 0, sizeof L);
    strncpy(L.ssid, argv[1], 32);
    L.verbose = 1;
    L.data_rate = RATE_11M;
    int fixed_rate = 0;
    if (getenv("RT2570_RATE")) { L.data_rate = atoi(getenv("RT2570_RATE")); fixed_rate = 1; }

    char pass[128];
    if (read_passphrase("WPA2 passphrase (empty for an open network): ", pass, sizeof pass) == 0 && pass[0]) {
        size_t pl = strlen(pass);
        if (pl < 8 || pl > 63) { fprintf(stderr, "passphrase must be 8-63 characters\n"); return 2; }
        pbkdf2_sha1(pass, (const uint8_t *)L.ssid, strlen(L.ssid), 4096, L.pmk, 32);
        L.have_pmk = 1;
    }
    memset(pass, 0, sizeof pass);

    rt2570 d; int r = rt_open(&d);
    if (r) { fprintf(stderr, "adapter not found or busy (%d)\n", r); return 1; }
    L.d = &d;
    if (rt_radio_on(&d)) { rt_close(&d); return 1; }
    if (!getenv("RT2570_SYNC") && rt_async_start(&d)) fprintf(stderr, "async USB unavailable, using synchronous I/O\n");

    signal(SIGINT, on_signal); signal(SIGTERM, on_signal);
    if (netif_open(&N, d.mac)) { fprintf(stderr, "could not create the network interface\n"); rt_radio_off(&d); rt_close(&d); return 1; }
    printf("Interface %s created (MAC %02x:%02x:%02x:%02x:%02x:%02x)\n", N.name,
           d.mac[0], d.mac[1], d.mac[2], d.mac[3], d.mac[4], d.mac[5]);

    pthread_t th; pthread_create(&th, NULL, host_to_air, NULL);

    int dhcp_started = 0; long last_stat = wlan_now_ms(); uint8_t eth[2048];
    while (running) {
        if (!link_up) {
            printf("Connecting to \"%s\"...\n", L.ssid);
            if (wlan_join(&L)) { sleep(2); continue; }
            link_up = 1;
            printf("Link up (signal %d dBm).\n", L.rssi);
            rt_set_led(&d, 1);
            if (!dhcp_started) { netif_dhcp(&N); dhcp_started = 1; }
        }
        int len;
        r = wlan_poll(&L, eth, &len, 200);
        if (r == 1) { netif_write(&N, eth, len); rx_frames++; }
        else if (r == -2) { link_up = 0; rt_set_led(&d, 0); }
        else if (r == -1) { fprintf(stderr, "USB error: adapter unplugged?\n"); break; }
        /* Data rate: picked from signal strength (the RT2570 reports no per-frame TX
         * status, so there is no retry feedback to adapt on). Override live with
         * echo <rate in 500 kb/s units, 0 = auto> > /tmp/rt2570d.rate */
        static long last_ctl; static int override_rate;
        if (wlan_now_ms() - last_ctl > 1000) {
            last_ctl = wlan_now_ms();
            if (link_up) rt_tune_rx(&d, L.rssi);
            /* echo <0..31, or -1 for the EEPROM value> > /tmp/rt2570d.txpower */
            FILE *pf = fopen("/tmp/rt2570d.txpower", "r"); int np = -1;
            if (pf) { if (fscanf(pf, "%d", &np) != 1) np = -1; fclose(pf); }
            if (np > 31) np = -1;
            if (np != d.txpower && link_up) {
                d.txpower = np; rt_set_channel(&d, L.ch);
                printf("TX power %s%d\n", np < 0 ? "EEPROM default, was " : "", np < 0 ? d.eeprom[0x1e * 2 + L.ch - 1] : np);
            }
            FILE *cf = fopen("/tmp/rt2570d.rate", "r");
            int nr = 0;
            if (cf) { if (fscanf(cf, "%d", &nr) != 1) nr = 0; fclose(cf); }
            if (nr == 2 || nr == 4 || nr == 11 || nr == 22 || nr == 12 || nr == 18 || nr == 24 ||
                nr == 36 || nr == 48 || nr == 72 || nr == 96 || nr == 108) override_rate = nr;
            else override_rate = 0;
            int want = override_rate ? override_rate : fixed_rate ? L.data_rate :
                       L.rssi >= -65 ? RATE_54M : L.rssi >= -70 ? RATE_36M : L.rssi >= -75 ? RATE_24M :
                       L.rssi >= -80 ? RATE_11M : L.rssi >= -85 ? RATE_5M5 : RATE_1M;
            if (want != L.data_rate) {
                L.data_rate = want;
                printf("Data rate %g Mb/s (%s, signal %d dBm)\n", want / 2.0, override_rate ? "manual" : "auto", L.rssi);
            }
        }
        if (wlan_now_ms() - last_stat > 10000) {
            printf("[stats] signal %d dBm, rate %g Mb/s, R17 0x%02x, %lu frames in, %lu frames out\n", L.rssi, L.data_rate / 2.0, d.r17, rx_frames, tx_frames);
            last_stat = wlan_now_ms();
        }
    }
    printf("\nShutting down...\n");
    running = 0;
    pthread_join(th, NULL);       /* reader wakes within 250 ms */
    if (link_up) wlan_leave(&L);
    rt_set_led(&d, 0);
    netif_close(&N);
    rt_radio_off(&d);
    rt_close(&d);
    return 0;
}
