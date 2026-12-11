#include "rt2570.h"
#include <stdio.h>
int main(void) {
    rt2570 d; int r = rt_open(&d);
    if (r) { fprintf(stderr, "open failed (%d): device missing, busy, or no permission\n", r); rt_close(&d); return 1; }
    const uint8_t *m = d.eeprom + EEPROM_MAC_W * 2;
    printf("ASIC version (MAC_CSR0): 0x%04x\n", d.asic_rev);
    printf("MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", m[0],m[1],m[2],m[3],m[4],m[5]);
    printf("Antenna word: 0x%04x  RF chip: %s (%u)  TX ant %d  RX ant %d\n",
           rt_eeprom_word(&d, EEPROM_ANT_W), rt_rf_name(d.rf), d.rf, d.ant_tx, d.ant_rx);
    printf("Bulk endpoints: in 0x%02x  out 0x%02x\n", d.ep_in, d.ep_out);
    rt_close(&d); return 0;
}
