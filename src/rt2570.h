/* RT2570 (Linksys WUSB54G v4) userspace driver.
 * Register map and init sequences ported from Linux drivers/net/wireless/
 * ralink/rt2x00/rt2500usb.[ch] (GPL-2.0); this project is GPL-2.0 as a result. */
#pragma once
#include <stdint.h>
#include <libusb.h>

#define RT_VID 0x13b1
#define RT_PID 0x000d

/* vendor requests */
#define USB_DEVICE_MODE  0x01
#define USB_SINGLE_WRITE 0x02
#define USB_MULTI_WRITE  0x06
#define USB_MULTI_READ   0x07
#define USB_EEPROM_READ  0x09
#define USB_MODE_TEST    4

/* registers */
#define MAC_CSR0  0x0400
#define MAC_CSR1  0x0402
#define MAC_CSR8  0x0410
#define MAC_CSR9  0x0412
#define MAC_CSR11 0x0416
#define MAC_CSR13 0x041a
#define MAC_CSR14 0x041c
#define MAC_CSR15 0x041e
#define MAC_CSR16 0x0420
#define MAC_CSR17 0x0422
#define MAC_CSR18 0x0424
#define MAC_CSR22 0x042c
#define TXRX_CSR0 0x0440
#define TXRX_CSR1 0x0442
#define TXRX_CSR2 0x0444
#define TXRX_CSR5 0x044a
#define TXRX_CSR6 0x044c
#define TXRX_CSR7 0x044e
#define TXRX_CSR8 0x0450
#define TXRX_CSR19 0x0466
#define TXRX_CSR21 0x046a
#define PHY_CSR2  0x04c4
#define PHY_CSR4  0x04c8
#define PHY_CSR5  0x04ca
#define PHY_CSR6  0x04cc
#define PHY_CSR7  0x04ce
#define PHY_CSR8  0x04d0
#define PHY_CSR9  0x04d2
#define PHY_CSR10 0x04d4

/* EEPROM (word offsets as in Linux; byte = word*2) */
#define EEPROM_SIZE      0x6e
#define EEPROM_MAC_W     0x02
#define EEPROM_ANT_W     0x0b
#define EEPROM_BBP_W     0x0e
#define EEPROM_BBP_N     16
#define EEPROM_TXPWR_W   0x1e
#define EEPROM_CALIB_W   0x36

#define RF2522  0
#define RF2523  1
#define RF2524  2
#define RF2525  3
#define RF2525E 5
#define RF5222  0x10

#define RXD_SIZE   16
#define TXD_SIZE   20
#define MAC_CSR2  0x0404
#define MAC_CSR3  0x0406
#define MAC_CSR4  0x0408

/* TX rates (units of 500 kb/s, as in 802.11 rate IEs) */
enum { RATE_1M = 2, RATE_2M = 4, RATE_5M5 = 11, RATE_11M = 22,
       RATE_6M = 12, RATE_9M = 18, RATE_12M = 24, RATE_18M = 36,
       RATE_24M = 48, RATE_36M = 72, RATE_48M = 96, RATE_54M = 108 };
#define RX_BUF     (2432 + RXD_SIZE)

struct rt_async;
typedef struct {
    libusb_context *ctx; libusb_device_handle *h;
    struct rt_async *as;          /* queued USB transfers (NULL = synchronous I/O) */
    uint8_t ep_in, ep_out; uint16_t out_maxpkt;
    uint8_t mac[6];
    uint8_t eeprom[EEPROM_SIZE];
    uint16_t asic_rev; unsigned rf; int rssi_offset;
    int ant_tx, ant_rx;
    int r17, large_rssi, r17_fixed;   /* RX tuning state; r17_fixed: 0 = auto, else forced value */
    int short_pre;                /* send CCK (2-11 Mb/s) frames and ACKs with short preamble */
    int hwcrypt;                  /* CCMP keys loaded into the chip */
    int txpower;                  /* -1 = EEPROM per-channel value, else 0..31 */
} rt2570;

typedef struct { int len; int rssi_dbm; int crc_err; int ofdm; int signal; const uint8_t *data;
                 int hw_decrypted, hw_cipher_err; uint8_t iv[8]; } rt_rx;

int  rt_open(rt2570 *d);
/* Switch to queued asynchronous USB I/O (several RX/TX transfers in flight, an
 * event thread). rt_recv/rt_send keep the same API. Call after rt_open. */
int  rt_async_start(rt2570 *d);
void rt_close(rt2570 *d);
int  rt_reg_read(rt2570 *d, uint16_t off, uint16_t *val);
int  rt_reg_write(rt2570 *d, uint16_t off, uint16_t val);
uint16_t rt_eeprom_word(rt2570 *d, unsigned w);
const char *rt_rf_name(unsigned rf);
int  rt_radio_on(rt2570 *d);
void rt_radio_off(rt2570 *d);
int  rt_set_channel(rt2570 *d, int ch);
int  rt_rx_enable(rt2570 *d, int promisc);
/* Receiver-gain tuning by signal strength (port of Ralink AsicBbpTuning, without the
 * false-CCA feedback). Call about once a second while connected. */
void rt_tune_rx(rt2570 *d, int rssi_dbm);
/* LED: 0 = off, 1 = link (solid, hardware blinks on activity). */
unsigned long rt_rx_dropped(rt2570 *d);
/* TX result counters since the last call (the chip clears them on read):
 * c[0] sent first time, c[1] after one retry, c[2] after several, c[3] failed. */
int  rt_tx_stats(rt2570 *d, unsigned c[4]);
/* Hardware CCMP: pairwise TK in key entry 0, group key in entry gtkid. NULL tk = clear all. */
void rt_set_keys(rt2570 *d, const uint8_t *tk, const uint8_t *gtk, int gtkid);
/* Like rt_send, but for a frame carrying a CCMP header (unencrypted body, no MIC) that the
 * chip encrypts with key entry `key`; hdrlen = 802.11 header length. */
int  rt_send_hwccmp(rt2570 *d, const uint8_t *frame, int len, int hdrlen, int key, int rate);
void rt_set_led(rt2570 *d, int link);
/* Program BSSID, basic-rate bitmap (bit0=1M,1=2M,2=5.5M,3=11M,4..=OFDM 6..54) and
 * 802.11b/g timing; needed for the hardware to auto-ACK unicast frames. */
int  rt_config_bss(rt2570 *d, const uint8_t bssid[6], uint16_t basic_rates, int short_slot);
/* Access point mode: BSSID = our MAC, accept ToDS frames, no TSF sync to other BSSs
 * (beacons are sent by software). ap=0 goes back to station filtering. */
int  rt_config_ap(rt2570 *d, int ap, int short_slot);
/* Transmit one 802.11 frame (no FCS; hardware appends it).
 * rate: RATE_*; ack: 1 for unicast frames that expect an ACK. */
int  rt_send(rt2570 *d, const uint8_t *frame, int len, int rate, int ack);
/* Receive one frame; returns 1 on frame, 0 on timeout, <0 on error. */
int  rt_recv(rt2570 *d, uint8_t *buf, rt_rx *out, unsigned timeout_ms);
