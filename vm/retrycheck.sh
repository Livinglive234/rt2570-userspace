#!/bin/sh
# Run as root in the VM with the WUSB54G attached. Joins SSID with Linux's rt2500usb
# while a monitor interface on the same radio records every received frame, so we
# can count how often the AP retransmits frames addressed to us (= our ACKs missing).
set -e
SSID="$1"; [ -n "$SSID" ] || { echo "usage: $0 SSID"; exit 1; }
apt-get install -y tcpdump wpasupplicant iw >/dev/null
PHY=$(ls /sys/class/ieee80211 | head -1)
IF=$(ls /sys/class/ieee80211/$PHY/device/net | grep -v mon | head -1)
iw dev mon0 del 2>/dev/null || true
iw phy "$PHY" interface add mon0 type monitor flags otherbss control
ip link set mon0 up
stty -echo; printf "WPA2 passphrase for %s: " "$SSID"; read PSK; stty echo; echo
CONF=$(mktemp); chmod 600 "$CONF"
wpa_passphrase "$SSID" "$PSK" | grep -v '#psk' > "$CONF"; PSK=""
ip link set "$IF" up
tcpdump -i mon0 -w /root/linux-mon.pcap -U 2>/dev/null &
TD=$!
sleep 1
timeout 20 wpa_supplicant -i "$IF" -c "$CONF" 2>&1 | grep -E "CTRL-EVENT-(CONNECTED|DISCONNECTED)" || true
rm -f "$CONF"
kill $TD; sleep 1
iw dev mon0 del
MAC=$(cat /sys/class/net/$IF/address)
echo "frames to $MAC:  total / retries"
tcpdump -r /root/linux-mon.pcap -nn "wlan addr1 $MAC" 2>/dev/null | wc -l
tcpdump -r /root/linux-mon.pcap -nn "wlan addr1 $MAC and wlan[1] & 0x08 != 0" 2>/dev/null | wc -l
