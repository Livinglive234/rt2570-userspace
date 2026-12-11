#!/bin/sh
# Download speed through feth100 at each transmit rate (rates in 500 kb/s units).
# Downloads mostly measure RX; uploads (POST) measure our TX rate.
for r in ${@:-2 22 12 24 48 108}; do
  echo $r > /tmp/rt2570d.rate; sleep 2
  dn=$(curl -s --interface feth100 -o /dev/null --max-time 25 -w "%{speed_download}" "https://speed.cloudflare.com/__down?bytes=1000000")
  up=$(head -c 300000 /dev/zero | curl -s --interface feth100 -o /dev/null --max-time 25 -w "%{speed_upload}" --data-binary @- "https://speed.cloudflare.com/__up")
  png=$(ping -b feth100 -c 5 -i 0.3 1.1.1.1 2>/dev/null | awk -F'[ %]' '/packet loss/{print $7"%"}')
  printf "TX rate %5s Mb/s: down %8.0f kB/s  up %8.0f kB/s  ping loss %s\n" $(echo "$r/2" | bc -l | sed 's/\.0*$//;s/0*$//') $(echo "$dn/1000" | bc -l) $(echo "$up/1000" | bc -l) "$png"
done
