#!/bin/bash
D="${DEVICE:?usage: DEVICE=ip:5555 ./autotest.sh}"
LOG="$(cd "$(dirname "$0")" && pwd)/autotest.log"
BINS=(p2b_32k_16_8m p2b_32k_64_8m p2b_32k_128_8m p2b_32k_4_1m p2b_64k_16_8m p2b_64k_4_1m)
online() {
  timeout 8 adb connect $D >/dev/null 2>&1
  [ "$(timeout 8 adb -s $D get-state 2>/dev/null | tr -d '\r')" = "device" ]
}
wait_online() { for k in $(seq 1 24); do online && return 0; sleep 5; done; return 1; }
for i in $(seq 1 5); do
  bin=${BINS[$(((i-1) % 6))]}
  if ! wait_online; then echo "run $i: no device, abort" >> $LOG; exit 2; fi
  base=$(timeout 10 adb -s $D shell 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null | tr -d '\r\n')
  timeout 10 adb -s $D shell 'rm -f /data/local/tmp/bootid_seen.txt' >/dev/null 2>&1
  timeout 10 adb -s $D shell '(nohup /data/local/tmp/bootid_watch >/dev/null 2>&1 &); echo ok' >/dev/null 2>&1
  sleep 1
  timeout 160 adb -s $D shell "timeout 120 /data/local/tmp/$bin >/dev/null 2>&1" >/dev/null 2>&1
  sleep 5
  if ! wait_online; then echo "run $i $bin: device offline >2min, abort" >> $LOG; exit 2; fi
  seen=$(timeout 10 adb -s $D shell 'cat /data/local/tmp/bootid_seen.txt 2>/dev/null' 2>/dev/null | tr -d '\r')
  n=$(printf '%s\n' "$seen" | grep -c .)
  echo "run $i/5 bin=$bin lines=$n base=$base seen=$(echo "$seen" | tr '\n' '|')" >> $LOG
  if [ "$n" -ge 2 ]; then echo "SUCCESS run $i bin=$bin" >> $LOG; exit 0; fi
done
echo "batch done" >> $LOG
