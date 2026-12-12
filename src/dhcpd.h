/* Minimal DHCP server for access point mode. It answers on the radio side, before
 * frames reach the OS, so it needs no OS DHCP service on any platform.
 * Clients get 192.168.230.10-59, gateway/DNS forwarder is the host (192.168.230.1). */
#pragma once
#include <stdint.h>

#define AP_NET_HOST "192.168.230.1"
#define AP_NET_CIDR "192.168.230.0/24"

typedef struct {
    uint8_t mac[6]; uint8_t ip4; long expires;
    char name[33];                     /* host name the device sent (option 12), cleaned */
    char kind[12];                     /* guessed from its DHCP request: iPhone, Android, Windows... */
} dhcp_lease;
typedef struct {
    uint8_t server_mac[6];
    uint8_t dns[2][4]; int ndns;
    dhcp_lease lease[50];
} dhcpd;

/* If eth is a DHCP request from a client, writes the reply Ethernet frame to out and
 * returns its length; returns 0 for anything else (forward it to the host as usual). */
int dhcpd_handle(dhcpd *s, const uint8_t *eth, int len, uint8_t *out);
/* The IP leased to mac, as text, or "" if none. */
void dhcpd_ip_of(dhcpd *s, const uint8_t mac[6], char *out, int n);
/* The name and kind recorded for mac ("" when unknown). */
void dhcpd_name_of(dhcpd *s, const uint8_t mac[6], char *name, int nn, char *kind, int kn);
/* Load DNS servers from the host (resolv.conf); falls back to 1.1.1.1. */
void dhcpd_load_dns(dhcpd *s);
