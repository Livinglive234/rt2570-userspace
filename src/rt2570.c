#include "rt2570.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
static void msleep(unsigned ms) { Sleep(ms); }
#else
#include <unistd.h>
static void msleep(unsigned ms) { usleep(ms * 1000); }
#endif

#define TMO 500
#define BUSY_COUNT 100

static uint16_t setf(uint16_t r, uint16_t mask, unsigned v) {
    unsigned sh = __builtin_ctz(mask);
    return (r & ~mask) | ((v << sh) & mask);
}
static unsigned getf(uint32_t r, uint32_t mask) { return (r & mask) >> __builtin_ctz(mask); }

/* ---------- USB / register access ---------- */
int rt_open(rt2570 *d) {
    memset(d, 0, sizeof *d);
    if (libusb_init(&d->ctx)) return -1;
    d->h = libusb_open_device_with_vid_pid(d->ctx, RT_VID, RT_PID);
    if (!d->h) return -2;
    libusb_set_auto_detach_kernel_driver(d->h, 1); /* Linux: unbinds rt2500usb */
    if (libusb_claim_interface(d->h, 0)) return -3;

    struct libusb_config_descriptor *cfg;
    if (libusb_get_active_config_descriptor(libusb_get_device(d->h), &cfg) == 0) {
        const struct libusb_interface_descriptor *id = &cfg->interface[0].altsetting[0];
        for (int i = 0; i < id->bNumEndpoints; i++) {
            const struct libusb_endpoint_descriptor *ep = &id->endpoint[i];
            if ((ep->bmAttributes & 3) != LIBUSB_TRANSFER_TYPE_BULK) continue;
            if (ep->bEndpointAddress & 0x80) { if (!d->ep_in) d->ep_in = ep->bEndpointAddress; }
            else if (!d->ep_out) { d->ep_out = ep->bEndpointAddress; d->out_maxpkt = ep->wMaxPacketSize; }
        }
        libusb_free_config_descriptor(cfg);
    }
    if (!d->ep_in || !d->ep_out) return -4;
    if (!d->out_maxpkt) d->out_maxpkt = 64;

    if (libusb_control_transfer(d->h, 0xC0, USB_EEPROM_READ, 0, 0, d->eeprom, EEPROM_SIZE, TMO) != EEPROM_SIZE)
        return -5;
    uint16_t ant = rt_eeprom_word(d, EEPROM_ANT_W);
    d->rf = ant >> 11;
    d->ant_tx = (ant >> 2) & 3;
    d->ant_rx = (ant >> 4) & 3;
    uint16_t cal = rt_eeprom_word(d, EEPROM_CALIB_W);
    d->rssi_offset = (cal == 0xffff) ? 120 : (cal & 0xff);
    d->txpower = -1;
    memcpy(d->mac, d->eeprom + EEPROM_MAC_W * 2, 6);
    if (rt_reg_read(d, MAC_CSR0, &d->asic_rev)) return -6;
    return 0;
}

static void async_stop(rt2570 *d);
void rt_close(rt2570 *d) {
    if (d->as) async_stop(d);
    if (d->h) { libusb_release_interface(d->h, 0); libusb_close(d->h); }
    if (d->ctx) libusb_exit(d->ctx);
    d->h = NULL; d->ctx = NULL;
}

int rt_reg_read(rt2570 *d, uint16_t off, uint16_t *val) {
    uint8_t b[2];
    if (libusb_control_transfer(d->h, 0xC0, USB_MULTI_READ, 0, off, b, 2, TMO) != 2) return -1;
    *val = b[0] | b[1] << 8; return 0;
}
int rt_reg_write(rt2570 *d, uint16_t off, uint16_t val) {
    uint8_t b[2] = { val & 0xff, val >> 8 };
    return libusb_control_transfer(d->h, 0x40, USB_MULTI_WRITE, 0, off, b, 2, TMO) == 2 ? 0 : -1;
}
static uint16_t rd(rt2570 *d, uint16_t off) { uint16_t v = 0xffff; rt_reg_read(d, off, &v); return v; }
#define wr rt_reg_write

uint16_t rt_eeprom_word(rt2570 *d, unsigned w) { return d->eeprom[w*2] | d->eeprom[w*2+1] << 8; }

const char *rt_rf_name(unsigned rf) {
    switch (rf) { case RF2522: return "RF2522"; case RF2523: return "RF2523"; case RF2524: return "RF2524";
    case RF2525: return "RF2525"; case RF2525E: return "RF2525E"; case RF5222: return "RF5222"; }
    return "unknown";
}

/* ---------- BBP / RF indirect access ---------- */
static int wait_bit(rt2570 *d, uint16_t reg, uint16_t mask, uint16_t *out) {
    for (int i = 0; i < BUSY_COUNT; i++) {
        uint16_t v = rd(d, reg);
        if (!(v & mask)) { if (out) *out = v; return 1; }
    }
    fprintf(stderr, "rt2570: indirect access timeout on 0x%04x\n", reg);
    return 0;
}
static void bbp_write(rt2570 *d, unsigned id, uint8_t v) {
    if (wait_bit(d, PHY_CSR8, 0x0001, NULL))
        wr(d, PHY_CSR7, (uint16_t)(v | (id & 0x7f) << 8));
}
static uint8_t bbp_read(rt2570 *d, unsigned id) {
    uint16_t r = 0xffff;
    if (wait_bit(d, PHY_CSR8, 0x0001, NULL)) {
        wr(d, PHY_CSR7, (uint16_t)((id & 0x7f) << 8 | 0x8000));
        if (wait_bit(d, PHY_CSR8, 0x0001, NULL)) r = rd(d, PHY_CSR7);
    }
    return r & 0xff;
}
static void rf_write(rt2570 *d, uint32_t v) {
    if (!wait_bit(d, PHY_CSR10, 0x8000, NULL)) return;
    wr(d, PHY_CSR9, v & 0xffff);
    wr(d, PHY_CSR10, (uint16_t)(((v >> 16) & 0xff) | 20 << 8 | 0x8000));
}

/* ---------- power state / init ---------- */
static int set_state_awake(rt2570 *d) {
    const unsigned st = 3; /* STATE_AWAKE */
    uint16_t r = 0;
    r = setf(r, 0x0006, st); r = setf(r, 0x0018, st);
    wr(d, MAC_CSR17, r);
    r |= 0x0001;
    wr(d, MAC_CSR17, r);
    for (int i = 0; i < BUSY_COUNT; i++) {
        uint16_t r2 = rd(d, MAC_CSR17);
        if (getf(r2, 0x0060) == st && getf(r2, 0x0180) == st) return 0;
        wr(d, MAC_CSR17, r);
        msleep(30);
    }
    return -1;
}

static int init_registers(rt2570 *d) {
    uint16_t r;
    /* Linux rt2x00usb_vendor_request_sw(req, offset, value): wValue = value, wIndex = offset */
    libusb_control_transfer(d->h, 0x40, USB_DEVICE_MODE, USB_MODE_TEST, 0x0001, NULL, 0, TMO);
    libusb_control_transfer(d->h, 0x40, USB_SINGLE_WRITE, 0x00f0, 0x0308, NULL, 0, TMO);

    wr(d, TXRX_CSR2, rd(d, TXRX_CSR2) | 0x0001); /* disable RX */
    wr(d, MAC_CSR13, 0x1111);
    wr(d, MAC_CSR14, 0x1e11);

    r = rd(d, MAC_CSR1); r = (r & ~0x7) | 0x3; wr(d, MAC_CSR1, r); /* soft+bbp reset */
    r = rd(d, MAC_CSR1); r &= ~0x7;            wr(d, MAC_CSR1, r);

    wr(d, TXRX_CSR5, (rd(d, TXRX_CSR5) & 0) | 13 | 0x80 | 12 << 8 | 0x8000);
    wr(d, TXRX_CSR6, 10 | 0x80 | 11 << 8 | 0x8000);
    wr(d, TXRX_CSR7, 7  | 0x80 | 6  << 8 | 0x8000);
    wr(d, TXRX_CSR8, 5  | 0x80);

    wr(d, TXRX_CSR19, rd(d, TXRX_CSR19) & ~0x001f);
    wr(d, TXRX_CSR21, 0xe78f);
    wr(d, MAC_CSR9, 0xff1d);

    if (set_state_awake(d)) { fprintf(stderr, "rt2570: failed to wake device\n"); return -1; }

    r = rd(d, MAC_CSR1); r = (r & ~0x7) | 0x4; wr(d, MAC_CSR1, r); /* host ready */

    if ((d->asic_rev & 0xf) >= 3) r = rd(d, PHY_CSR2) & ~0x0002;
    else r = 0x0002 | 0x3000;
    wr(d, PHY_CSR2, r);

    wr(d, MAC_CSR11, 0x0002);
    wr(d, MAC_CSR22, 0x0053);
    wr(d, MAC_CSR15, 0x01ee);
    wr(d, MAC_CSR16, 0x0000);
    wr(d, MAC_CSR8, setf(rd(d, MAC_CSR8), 0x0fff, 2432));
    r = rd(d, TXRX_CSR0); r = setf(r, 0x0007, 0); r = setf(r, 0x01f8, 24); r = setf(r, 0x1e00, 0);
    wr(d, TXRX_CSR0, r);
    wr(d, MAC_CSR18, setf(rd(d, MAC_CSR18), 0x00ff, 90));
    wr(d, PHY_CSR4, rd(d, PHY_CSR4) | 0x0001);
    wr(d, TXRX_CSR1, rd(d, TXRX_CSR1) | 0x8000);
    return 0;
}

static int init_bbp(rt2570 *d) {
    int ok = 0;
    for (int i = 0; i < BUSY_COUNT; i++) {
        uint8_t v = bbp_read(d, 0);
        if (v != 0xff && v != 0x00) { ok = 1; break; }
    }
    if (!ok) { fprintf(stderr, "rt2570: BBP not ready\n"); return -1; }
    static const uint8_t init[][2] = {
        {3,0x02},{4,0x19},{14,0x1c},{15,0x30},{16,0xac},{18,0x18},{19,0xff},{20,0x1e},
        {21,0x08},{22,0x08},{23,0x08},{24,0x80},{25,0x50},{26,0x08},{27,0x23},{30,0x10},
        {31,0x2b},{32,0xb9},{34,0x12},{35,0x50},{39,0xc4},{40,0x02},{41,0x60},{53,0x10},
        {54,0x18},{56,0x08},{57,0x10},{58,0x08},{61,0x60},{62,0x10},{75,0xff}};
    for (size_t i = 0; i < sizeof init / sizeof *init; i++) bbp_write(d, init[i][0], init[i][1]);
    for (int i = 0; i < EEPROM_BBP_N; i++) {
        uint16_t w = rt_eeprom_word(d, EEPROM_BBP_W + i);
        if (w != 0xffff && w != 0) bbp_write(d, w >> 8, w & 0xff);
    }
    return 0;
}

static void config_antenna(rt2570 *d) {
    /* rt2x00 enum: 0 SW div, 1 A, 2 B, 3 HW div; SW div -> HW div. */
    int tx = d->ant_tx ? d->ant_tx : 3, rx = d->ant_rx ? d->ant_rx : 3;
    uint8_t r2 = bbp_read(d, 2), r14 = bbp_read(d, 14);
    uint16_t c5 = rd(d, PHY_CSR5), c6 = rd(d, PHY_CSR6);
    unsigned txv = tx == 3 ? 1 : tx == 1 ? 0 : 2;
    unsigned rxv = rx == 3 ? 1 : rx == 1 ? 0 : 2;
    r2 = (r2 & ~3) | txv; c5 = setf(c5, 3, txv); c6 = setf(c6, 3, txv);
    r14 = (r14 & ~3) | rxv;
    if (d->rf == RF2525E || d->rf == RF5222) {
        r2 |= 4; c5 |= 4; c6 |= 4;
        if (d->rf == RF2525E) r14 &= ~4;
    } else { c5 &= ~4; c6 &= ~4; }
    bbp_write(d, 2, r2); bbp_write(d, 14, r14);
    wr(d, PHY_CSR5, c5); wr(d, PHY_CSR6, c6);
}

int rt_radio_on(rt2570 *d) {
    if (d->rf != RF2525E) {
        fprintf(stderr, "rt2570: only RF2525E channel tables are ported so far (have %s)\n", rt_rf_name(d->rf));
        return -1;
    }
    /* Linux rt2500usb_probe_hw: GPIO0 is the rfkill switch input; with its
     * direction left as output the chip never sends ACKs (verified by sniffing). */
    wr(d, 0x0426, rd(d, 0x0426) & ~0x0100);       /* MAC_CSR19: DIR0 = input */
    if (init_registers(d) || init_bbp(d)) return -1;
    config_antenna(d);
    /* BBP R17 (VGC / RX gain): Ralink's rt2570 driver starts at 0x48. With the
     * lower values Linux rt2500usb leaves (0x32-0x3d) the chip sends no auto-ACKs:
     * the AP retransmitted ~80% of frames; with 0x48, ~0%. */
    d->r17 = getenv("RT2570_R17") ? (int)strtol(getenv("RT2570_R17"), NULL, 0) : 0x48;
    bbp_write(d, 17, (uint8_t)d->r17);
    d->large_rssi = -1;
    wr(d, MAC_CSR2, d->mac[0] | d->mac[1] << 8);
    wr(d, MAC_CSR3, d->mac[2] | d->mac[3] << 8);
    wr(d, MAC_CSR4, d->mac[4] | d->mac[5] << 8);
    return 0;
}

void rt_radio_off(rt2570 *d) {
    wr(d, TXRX_CSR2, rd(d, TXRX_CSR2) | 0x0001);
    wr(d, MAC_CSR13, 0x2121);
    wr(d, MAC_CSR14, 0x2121);
    wr(d, TXRX_CSR19, 0);
}

/* ---------- channels (RF2525E) ---------- */
static const uint32_t rf2525e[14][4] = {
    {0x00022010,0x0000089a,0x00060111,0x00000e1b},{0x00022010,0x0000089e,0x00060111,0x00000e07},
    {0x00022010,0x0000089e,0x00060111,0x00000e1b},{0x00022010,0x000008a2,0x00060111,0x00000e07},
    {0x00022010,0x000008a2,0x00060111,0x00000e1b},{0x00022010,0x000008a6,0x00060111,0x00000e07},
    {0x00022010,0x000008a6,0x00060111,0x00000e1b},{0x00022010,0x000008aa,0x00060111,0x00000e07},
    {0x00022010,0x000008aa,0x00060111,0x00000e1b},{0x00022010,0x000008ae,0x00060111,0x00000e07},
    {0x00022010,0x000008ae,0x00060111,0x00000e1b},{0x00022010,0x000008b2,0x00060111,0x00000e07},
    {0x00022010,0x000008b2,0x00060111,0x00000e1b},{0x00022010,0x000008b6,0x00060111,0x00000e23}};
static const uint32_t rf2525e_half[14] = {
    0x08aa,0x08ae,0x08ae,0x08b2,0x08b2,0x08b6,0x08b6,0x08ba,0x08ba,0x08be,0x08b7,0x0902,0x0902,0x0906};

int rt_set_channel(rt2570 *d, int ch) {
    if (ch < 1 || ch > 14) return -1;
    const uint32_t *v = rf2525e[ch-1];
    unsigned pw = d->eeprom[EEPROM_TXPWR_W*2 + ch - 1];
    if (pw > 31) pw = 24;
    if (d->txpower >= 0 && d->txpower <= 31) pw = (unsigned)d->txpower;
    uint32_t rf3 = (v[2] & ~0x3e00u) | (pw << 9);
    /* RF register number lives in the low 2 bits of each value word. */
    rf_write(d, rf2525e_half[ch-1]);
    rf_write(d, v[3]);
    rf_write(d, v[0]); rf_write(d, v[1]); rf_write(d, rf3); rf_write(d, v[3]);
    msleep(2);
    return 0;
}

int rt_rx_enable(rt2570 *d, int promisc) {
    uint16_t r = rd(d, TXRX_CSR2);
    r |= 0x0002 | 0x0004 | 0x0008 | 0x0040;       /* drop CRC, PHY, control, version err */
    if (promisc) r &= ~(0x0010 | 0x0020); else r |= 0x0010 | 0x0020;
    r &= ~(0x0200 | 0x0400);                      /* accept multicast+broadcast */
    r &= ~0x0001;                                 /* enable RX */
    return wr(d, TXRX_CSR2, r);
}

int rt_config_bss(rt2570 *d, const uint8_t b[6], uint16_t basic, int short_slot) {
    wr(d, 0x040a, b[0] | b[1] << 8);               /* MAC_CSR5-7: BSSID */
    wr(d, 0x040c, b[2] | b[3] << 8);
    wr(d, 0x040e, b[4] | b[5] << 8);
    wr(d, 0x0456, basic);                          /* TXRX_CSR11: basic rates (ACK/CTS rate) */
    wr(d, 0x0414, short_slot ? 9 : 20);            /* MAC_CSR10: slot time */
    /* MAC_CSR11 is SIFS minus the 5 us RX->TX switch time (Ralink's legacy rt2570
     * driver: 10 - PHY_TR_SWITCH_TIME). Writing a full 10 (as Linux rt2x00 does)
     * makes every auto-ACK ~5 us late and the AP ignores it. */
    wr(d, 0x0416, getenv("RT2570_SIFS") ? (uint16_t)atoi(getenv("RT2570_SIFS")) : 10 - 5);
    wr(d, 0x0418, 364);                            /* MAC_CSR12: EIFS, as the vendor driver */
    wr(d, 0x0454, rd(d, 0x0454) & ~0x0004);        /* TXRX_CSR10: ACK with long preamble */
    if (!getenv("RT2570_NOSYNC")) {
        /* Station mode, as Linux config_intf/config_erp: beacon interval (1/16 TU), TSF on, infra sync */
        wr(d, 0x0464, (uint16_t)(100 * 4) << 4);   /* TXRX_CSR18: interval = beacon_int*4 (Linux), offset 0 */
        uint16_t r = rd(d, TXRX_CSR19);
        r = (r & ~0x0007) | (1 << 1);              /* TSF_SYNC=1 (infra), counter off: as Linux */
        wr(d, TXRX_CSR19, r);
    }
    if (d->short_pre) wr(d, 0x0454, rd(d, 0x0454) | 0x0004);  /* TXRX_CSR10: ACK with short preamble */
    return 0;
}

int rt_config_ap(rt2570 *d, int ap, int short_slot) {
    uint16_t r = rd(d, TXRX_CSR2);
    if (!ap) return wr(d, TXRX_CSR2, r | 0x0020);
    rt_config_bss(d, d->mac, 0x000f, short_slot);      /* BSSID = us; 1/2/5.5/11 basic */
    wr(d, TXRX_CSR19, rd(d, TXRX_CSR19) & ~0x001f);    /* no TSF sync, no hardware beacons */
    r |= 0x0010;                                       /* still drop unicast not for us */
    r &= ~(0x0020 | 0x0200 | 0x0400);                  /* accept ToDS (frames from clients), mcast, bcast */
    return wr(d, TXRX_CSR2, r);
}

static int rx_dequeue(rt2570 *d, uint8_t *buf, int *got, unsigned timeout_ms);
int rt_recv(rt2570 *d, uint8_t *buf, rt_rx *out, unsigned timeout_ms) {
    int got = 0;
    if (d->as) {
        int q = rx_dequeue(d, buf, &got, timeout_ms);
        if (q <= 0) return q;
    } else {
        int r = libusb_bulk_transfer(d->h, d->ep_in, buf, RX_BUF, &got, timeout_ms);
        if (r == LIBUSB_ERROR_TIMEOUT) return 0;
        if (r) return -1;
    }
    if (got < RXD_SIZE) return 0;
    const uint8_t *desc = buf + got - RXD_SIZE;
    uint32_t w0 = desc[0] | desc[1]<<8 | desc[2]<<16 | (uint32_t)desc[3]<<24;
    uint32_t w1 = desc[4] | desc[5]<<8 | desc[6]<<16 | (uint32_t)desc[7]<<24;
    out->len = getf(w0, 0x0fff0000);
    if (out->len > got - RXD_SIZE) out->len = got - RXD_SIZE;
    out->crc_err = (w0 & 0xa0) != 0;
    out->rssi_dbm = (int)(w1 & 0xff) - d->rssi_offset;
    out->ofdm = (w0 & 0x40) != 0;
    out->signal = (w1 >> 8) & 0xff;
    out->data = buf;
    out->hw_decrypted = (w0 & 0x100) != 0;          /* RXD_W0_CIPHER */
    out->hw_cipher_err = (w0 & 0x200) != 0;         /* RXD_W0_CIPHER_ERROR */
    if (out->hw_decrypted) memcpy(out->iv, desc + 8, 8);   /* RXD_W2 IV, RXD_W3 EIV */
    return 1;
}

/* ---------- transmit ---------- */
static int ofdm_plcp(int rate) {
    switch (rate) { case RATE_6M: return 0x0b; case RATE_9M: return 0x0f; case RATE_12M: return 0x0a;
    case RATE_18M: return 0x0e; case RATE_24M: return 0x09; case RATE_36M: return 0x0d;
    case RATE_48M: return 0x08; case RATE_54M: return 0x0c; }
    return -1;
}

static int tx_enqueue(rt2570 *d, const uint8_t *buf, int len);
static int send_ex(rt2570 *d, const uint8_t *frame, int len, int rate, int ack, int key, int hdrlen) {
    static uint8_t buf[TXD_SIZE + 2400 + 4];
    if (len <= 0 || len > 2346) return -1;
    int flen = len + 4 + (key >= 0 ? 8 : 0);     /* on air: incl. FCS and the MIC the chip appends */
    int ofdm = ofdm_plcp(rate) >= 0;
    uint32_t w0 = 0, w1 = 0, w2 = 0;
    w0 |= 7u << 4;                               /* retry limit */
    if (ack) w0 |= 1u << 9;
    if (key >= 0) { w0 |= 1u << 29 | (uint32_t)(key & 3) << 30; w1 |= (uint32_t)hdrlen & 0x3f; }  /* CIPHER, KEY_ID, IV_OFFSET */
    if (ofdm) w0 |= 1u << 11;
    w0 |= 1u << 12;                              /* new sequence number */
    w0 |= (uint32_t)len << 16;
    w1 |= 2u << 6 | 5u << 8 | 10u << 12;        /* AIFS 2, CWmin 5, CWmax 10 */
    if (ofdm) {
        w2 = (uint32_t)ofdm_plcp(rate) | 0x04u << 8 /* SERVICE, as Linux */ | (uint32_t)(flen & 0x3f) << 16 | (uint32_t)((flen >> 6) & 0x3f) << 24;
    } else {
        int sig, us, svc = 0x04;
        switch (rate) { case RATE_1M: sig = 0x00; break; case RATE_2M: sig = 0x01; break;
                        case RATE_5M5: sig = 0x02; break; case RATE_11M: sig = 0x03; break; default: return -1; }
        int br = rate * 5;                       /* 100 kb/s units */
        us = flen * 80 / br;
        int res = flen * 80 % br;
        if (res) { us++; if (br == 110 && res <= 30) svc |= 0x80; } /* length extension */
        if (d->short_pre && rate != RATE_1M) sig |= 0x08;           /* short preamble */
        w2 = (uint32_t)sig | (uint32_t)svc << 8 | (uint32_t)(us & 0xff) << 16 | (uint32_t)((us >> 8) & 0xff) << 24;
    }
    memset(buf, 0, TXD_SIZE);
    for (int i = 0; i < 4; i++) { buf[i] = w0 >> 8*i; buf[4+i] = w1 >> 8*i; buf[8+i] = w2 >> 8*i; }
    if (key >= 0) memcpy(buf + 12, frame + hdrlen, 8);   /* TXD_W3 IV, TXD_W4 EIV: the CCMP header */
    memcpy(buf + TXD_SIZE, frame, len);
    int total = TXD_SIZE + len;
    if (total & 1) buf[total++] = 0;
    if (total % d->out_maxpkt == 0) { buf[total++] = 0; buf[total++] = 0; }
    if (d->as) return tx_enqueue(d, buf, total);
    int sent = 0;
    int r = libusb_bulk_transfer(d->h, d->ep_out, buf, total, &sent, TMO);
    return (r == 0 && sent == total) ? 0 : -1;
}

int rt_send(rt2570 *d, const uint8_t *frame, int len, int rate, int ack) {
    return send_ex(d, frame, len, rate, ack, -1, 0);
}
int rt_send_hwccmp(rt2570 *d, const uint8_t *frame, int len, int hdrlen, int key, int rate) {
    return send_ex(d, frame, len, rate, 1, key, hdrlen);
}

/* ---------- asynchronous USB I/O ----------
 * NRX bulk-IN transfers stay queued so the chip can always hand over frames; finished
 * frames go into a ring the caller drains. TX copies each frame into one of NTX slots
 * and submits it without waiting, so the radio is fed back to back. One thread runs
 * libusb's event loop. */
#ifdef _WIN32
#include <windows.h>
typedef CRITICAL_SECTION mtx_t; typedef CONDITION_VARIABLE cv_t; typedef HANDLE thr_t;
#define M_INIT(m) InitializeCriticalSection(m)
#define M_LOCK(m) EnterCriticalSection(m)
#define M_UNLOCK(m) LeaveCriticalSection(m)
#define CV_INIT(c) InitializeConditionVariable(c)
#define CV_SIGNAL(c) WakeAllConditionVariable(c)
static int cv_wait_ms(cv_t *c, mtx_t *m, unsigned ms) { return SleepConditionVariableCS(c, m, ms) ? 0 : 1; }
#else
#include <pthread.h>
#include <sys/time.h>
#include <errno.h>
typedef pthread_mutex_t mtx_t; typedef pthread_cond_t cv_t; typedef pthread_t thr_t;
#define M_INIT(m) pthread_mutex_init(m, NULL)
#define M_LOCK(m) pthread_mutex_lock(m)
#define M_UNLOCK(m) pthread_mutex_unlock(m)
#define CV_INIT(c) pthread_cond_init(c, NULL)
#define CV_SIGNAL(c) pthread_cond_broadcast(c)
static int cv_wait_ms(cv_t *c, mtx_t *m, unsigned ms) {
    struct timeval now; gettimeofday(&now, NULL);
    struct timespec ts; long ns = (now.tv_usec + (long)(ms % 1000) * 1000) * 1000;
    ts.tv_sec = now.tv_sec + ms / 1000 + ns / 1000000000; ts.tv_nsec = ns % 1000000000;
    return pthread_cond_timedwait(c, m, &ts) == ETIMEDOUT;
}
#endif

#define NRX 8
#define NTX 16
#define RING 64

struct rt_async {
    rt2570 *d;
    struct libusb_transfer *rx[NRX], *tx[NTX];
    uint8_t rxbuf[NRX][RX_BUF], txbuf[NTX][TXD_SIZE + 2400 + 8];
    int tx_busy[NTX], tx_inflight;
    uint8_t ring[RING][RX_BUF]; int ring_len[RING]; int head, tail, count;
    unsigned long dropped, tx_errors;
    mtx_t m; cv_t rx_cv, tx_cv;
    volatile int stop, rx_pending, fatal;
    thr_t thread;
};

static void LIBUSB_CALL rx_done(struct libusb_transfer *t) {
    struct rt_async *a = t->user_data;
    if (t->status == LIBUSB_TRANSFER_COMPLETED && t->actual_length >= RXD_SIZE) {
        M_LOCK(&a->m);
        if (a->count < RING) {
            memcpy(a->ring[a->head], t->buffer, t->actual_length);
            a->ring_len[a->head] = t->actual_length;
            a->head = (a->head + 1) % RING; a->count++;
            CV_SIGNAL(&a->rx_cv);
        } else a->dropped++;
        M_UNLOCK(&a->m);
    } else if (t->status == LIBUSB_TRANSFER_NO_DEVICE || t->status == LIBUSB_TRANSFER_ERROR) {
        a->fatal = 1;
    }
    if (!a->stop && !a->fatal && t->status != LIBUSB_TRANSFER_CANCELLED) {
        if (libusb_submit_transfer(t) == 0) return;
        a->fatal = 1;
    }
    M_LOCK(&a->m); a->rx_pending--; CV_SIGNAL(&a->rx_cv); M_UNLOCK(&a->m);
}

static void LIBUSB_CALL tx_done(struct libusb_transfer *t) {
    struct rt_async *a = t->user_data;
    M_LOCK(&a->m);
    if (t->status != LIBUSB_TRANSFER_COMPLETED) a->tx_errors++;
    if (t->status == LIBUSB_TRANSFER_NO_DEVICE) a->fatal = 1;
    for (int i = 0; i < NTX; i++) if (a->tx[i] == t) { a->tx_busy[i] = 0; break; }
    a->tx_inflight--;
    CV_SIGNAL(&a->tx_cv);
    M_UNLOCK(&a->m);
}

#ifdef _WIN32
static DWORD WINAPI event_loop(LPVOID p)
#else
static void *event_loop(void *p)
#endif
{
    struct rt_async *a = p;
    struct timeval tv = { 0, 100000 };
    while (!a->stop || a->rx_pending > 0 || a->tx_inflight > 0)
        libusb_handle_events_timeout_completed(a->d->ctx, &tv, NULL);
    return 0;
}

int rt_async_start(rt2570 *d) {
    struct rt_async *a = calloc(1, sizeof *a);
    if (!a) return -1;
    a->d = d; M_INIT(&a->m); CV_INIT(&a->rx_cv); CV_INIT(&a->tx_cv);
    for (int i = 0; i < NTX; i++) {
        a->tx[i] = libusb_alloc_transfer(0);
        libusb_fill_bulk_transfer(a->tx[i], d->h, d->ep_out, a->txbuf[i], 0, tx_done, a, TMO);
    }
    for (int i = 0; i < NRX; i++) {
        a->rx[i] = libusb_alloc_transfer(0);
        libusb_fill_bulk_transfer(a->rx[i], d->h, d->ep_in, a->rxbuf[i], RX_BUF, rx_done, a, 0);
        if (libusb_submit_transfer(a->rx[i]) == 0) a->rx_pending++;
    }
    if (!a->rx_pending) { free(a); return -1; }
#ifdef _WIN32
    a->thread = CreateThread(NULL, 0, event_loop, a, 0, NULL);
#else
    pthread_create(&a->thread, NULL, event_loop, a);
#endif
    d->as = a;
    return 0;
}

static int rx_dequeue(rt2570 *d, uint8_t *buf, int *got, unsigned timeout_ms) {
    struct rt_async *a = d->as;
    M_LOCK(&a->m);
    while (!a->count && !a->fatal)
        if (cv_wait_ms(&a->rx_cv, &a->m, timeout_ms)) break;
    if (!a->count) { int f = a->fatal; M_UNLOCK(&a->m); return f ? -1 : 0; }
    *got = a->ring_len[a->tail];
    memcpy(buf, a->ring[a->tail], *got);
    a->tail = (a->tail + 1) % RING; a->count--;
    M_UNLOCK(&a->m);
    return 1;
}

static int tx_enqueue(rt2570 *d, const uint8_t *buf, int len) {
    struct rt_async *a = d->as;
    M_LOCK(&a->m);
    int slot = -1;
    while (!a->fatal) {
        for (int i = 0; i < NTX; i++) if (!a->tx_busy[i]) { slot = i; break; }
        if (slot >= 0) break;
        if (cv_wait_ms(&a->tx_cv, &a->m, TMO)) break;          /* all slots busy too long */
    }
    if (slot < 0) { M_UNLOCK(&a->m); return -1; }
    a->tx_busy[slot] = 1; a->tx_inflight++;
    M_UNLOCK(&a->m);
    memcpy(a->txbuf[slot], buf, len);
    a->tx[slot]->length = len;
    if (libusb_submit_transfer(a->tx[slot]) != 0) {
        M_LOCK(&a->m); a->tx_busy[slot] = 0; a->tx_inflight--; M_UNLOCK(&a->m);
        return -1;
    }
    return 0;
}

static void async_stop(rt2570 *d) {
    struct rt_async *a = d->as;
    a->stop = 1;
    for (int i = 0; i < NRX; i++) libusb_cancel_transfer(a->rx[i]);
#ifdef _WIN32
    WaitForSingleObject(a->thread, 2000);
#else
    pthread_join(a->thread, NULL);
#endif
    for (int i = 0; i < NRX; i++) libusb_free_transfer(a->rx[i]);
    for (int i = 0; i < NTX; i++) libusb_free_transfer(a->tx[i]);
    d->as = NULL;
    free(a);
}

/* EEPROM BBP tuning bytes start at word 0x30 (Ralink layout); 0xff = use defaults. */
static int tune_byte(rt2570 *d, int i, int def) {
    int v = d->eeprom[0x30 * 2 + i];
    return v == 0xff ? def : v;
}

void rt_tune_rx(rt2570 *d, int dbm) {
    if (getenv("RT2570_R17")) return;
    if (d->r17_fixed) { if (d->r17 != d->r17_fixed) { bbp_write(d, 17, (uint8_t)d->r17_fixed); d->r17 = d->r17_fixed; } return; }                    /* manual override for testing */
    int thresh = tune_byte(d, 0, 45);
    int large = dbm + thresh > 0;
    if (large != d->large_rssi) {
        bbp_write(d, 24, (uint8_t)tune_byte(d, large ? 3 : 2, large ? 0x80 : 0x40));
        bbp_write(d, 25, (uint8_t)tune_byte(d, large ? 5 : 4, large ? 0x50 : 0x40));
        bbp_write(d, 61, (uint8_t)tune_byte(d, large ? 7 : 6, large ? 0x6d : 0x60));
        d->large_rssi = large;
    }
    int r17;
    if (dbm >= -40)      r17 = 0x60;
    else if (dbm >= -58) r17 = tune_byte(d, 10, 0x48);   /* short range */
    else if (dbm >= -74) r17 = tune_byte(d, 11, 0x41);   /* mid range */
    else {
        int upper = tune_byte(d, 8, 0x40);
        if (dbm < -77) upper -= (-77 - dbm);
        r17 = upper < 0x20 ? 0x20 : upper;
    }
    if (r17 != d->r17) { bbp_write(d, 17, (uint8_t)r17); d->r17 = r17; }
}

void rt_set_led(rt2570 *d, int link) {
    /* MAC_CSR20: bit1 LINK, bit0 ACTIVITY (hardware blinks on TX/RX), as Linux sets it */
    wr(d, 0x0428, link ? 0x0003 : 0x0000);
}

unsigned long rt_rx_dropped(rt2570 *d) { return d->as ? d->as->dropped : 0; }

int rt_tx_stats(rt2570 *d, unsigned c[4]) {
    for (int i = 0; i < 4; i++) c[i] = rd(d, (uint16_t)(0x04ec + 2 * i));   /* STA_CSR6..9 */
    return 0;
}

/* Key entries are 16 bytes at SEC_CSR0 (0x0480) + 16*idx. TXRX_CSR0 (0x0440): algorithm in
 * bits 0-2 (4 = AES-CCMP), IV offset (header length) in bits 3-8, valid-key mask in 9-12. */
void rt_set_keys(rt2570 *d, const uint8_t *tk, const uint8_t *gtk, int gtkid) {
    uint16_t r = rd(d, 0x0440) & ~0x1fff;
    if (!tk) { wr(d, 0x0440, r); d->hwcrypt = 0; return; }
    uint16_t mask = 1;
    for (int i = 0; i < 8; i++) wr(d, (uint16_t)(0x0480 + 2 * i), (uint16_t)(tk[2*i] | tk[2*i+1] << 8));
    if (gtk && gtkid >= 1 && gtkid <= 3) {
        for (int i = 0; i < 8; i++) wr(d, (uint16_t)(0x0480 + 16 * gtkid + 2 * i), (uint16_t)(gtk[2*i] | gtk[2*i+1] << 8));
        mask |= (uint16_t)(1u << gtkid);
    }
    wr(d, 0x0440, r | 4 | 24 << 3 | mask << 9);
    d->hwcrypt = 1;
}
