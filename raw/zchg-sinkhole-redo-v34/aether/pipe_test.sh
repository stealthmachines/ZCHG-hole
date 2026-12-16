#!/bin/sh
# loopback test of the windowed pipe: frames may be lost, reordered and duplicated; the stream must arrive exactly
PIPE_KEY=pipe-test-key ./pipe_udp sink 127.0.0.1 9981 127.0.0.1 2>/dev/null & SP=$!
sleep 1; rc=0
for cfg in "1 0 0 0" "16 0 0 0" "16 5 30 20" "32 3 50 30"; do
  set -- $cfg
  out=$(PIPE_KEY=pipe-test-key PIPE_WINDOW=$1 PIPE_LOSS=$2 PIPE_SWAP=$3 PIPE_DUP=$4 timeout 120 ./pipe_udp send 127.0.0.1 9981 65536 random json-log repeat zeros 2>&1)
  n=$(echo "$out" | grep -c "delivered exactly")
  if [ "$n" -ne 4 ]; then echo "FAIL window=$1 loss=$2 swap=$3 dup=$4"; echo "$out"; rc=1; else echo "PASS window=$1 loss=$2% swap=$3% dup=$4%: 4 of 4 payloads delivered exactly"; fi
done
kill $SP; [ $rc -eq 0 ] && echo "ALL PASS"; exit $rc
