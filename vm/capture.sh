#!/bin/sh
# Run as root inside the Debian VM, with the WUSB54G attached to the VM.
# Records all USB traffic of the rt2500usb driver while it joins a WPA2 network.
# Usage: sh capture.sh SSID      (prompts for the passphrase; nothing is logged)
set -e
SSID="$1"; [ -n "$SSID" ] || { echo "usage: $0 SSID"; exit 1; }

apt-get install -y wpasupplicant iw usbutils >/dev/null
BUS=$(lsusb -d 13b1:000d | awk '{print $2+0}')
[ -n "$BUS" ] || { echo "WUSB54G (13b1:000d) not visible: connect it to the VM in Fusion"; exit 1; }

modprobe usbmon
modprobe -r rt2500usb 2>/dev/null || true
sleep 1
cat /sys/kernel/debug/usb/usbmon/${BUS}u > /root/usbmon.txt &
MON=$!
sleep 1
modprobe rt2500usb
sleep 3
IF=$(ls /sys/class/ieee80211/*/device/net 2>/dev/null | head -1)
[ -n "$IF" ] || { kill $MON; echo "no wireless interface appeared"; exit 1; }
echo "interface: $IF"

stty -echo; printf "WPA2 passphrase for %s: " "$SSID"; read PSK; stty echo; echo
CONF=$(mktemp); chmod 600 "$CONF"
wpa_passphrase "$SSID" "$PSK" | grep -v '#psk' > "$CONF"; PSK=""
ip link set "$IF" up
timeout 25 wpa_supplicant -i "$IF" -c "$CONF" -d 2>&1 | grep -E "CTRL-EVENT|WPA: Key negotiation|4-Way" || true
rm -f "$CONF"
sleep 1; kill $MON
iw dev "$IF" station dump | head -20 || true
echo "Saved $(wc -l < /root/usbmon.txt) USB events to /root/usbmon.txt"
