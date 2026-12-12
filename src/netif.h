/* Host network interface carrying Ethernet frames between the OS stack and the driver.
 *  macOS : feth pair (feth100 = the interface the OS uses, feth101 = our BPF tap)
 *  Linux : TAP device (rt2570wlan0)
 *  Windows: not yet (TAP-Windows / Wintun planned) */
#pragma once
#include <stdint.h>

typedef struct {
    char name[32];          /* interface the OS uses */
    int fd;                 /* BPF fd (macOS) or TAP fd (Linux) */
    char peer[32];
    uint8_t *rbuf; int rbuf_len, rpos, rend;
} netif;

int  netif_open(netif *n, const uint8_t mac[6]);
/* Read one Ethernet frame, waiting at most ~250 ms. Returns length, 0 on timeout, <0 on error. */
int  netif_read(netif *n, uint8_t *buf, int max);
int  netif_write(netif *n, const uint8_t *buf, int len);
void netif_close(netif *n);
/* Start the OS DHCP client on the interface (macOS: ipconfig; Linux: prints a hint). */
void netif_dhcp(netif *n);

/* Access point mode: give the interface 192.168.230.1/24, turn on forwarding and NAT
 * the client subnet out of the default-route interface (written to uplink; "" if none). */
int  netif_share_start(netif *n, char *uplink, int ulen);
int  netif_share_uplink(netif *n, const char *uplink);     /* re-point NAT after the uplink changes */
void netif_current_uplink(netif *n, char *out, int len);
void netif_share_stop(netif *n);                          /* undo; the interface is left unconfigured */
