#!/bin/sh
# an attacker without the key against a running sink, and a sender with the wrong key; then the honest transfer must still work
PIPE_KEY=right-key-for-the-test ./pipe_udp sink 127.0.0.1 9985 127.0.0.1 2>/dev/null & SP=$!
sleep 1; rc=0
./pipe_attack 127.0.0.1 9985 right-key-for-the-test || rc=1
echo "a sender with the wrong key:"
out=$(PIPE_KEY=wrong-key timeout 60 ./pipe_udp send 127.0.0.1 9985 65536 json-log 2>&1)
echo "$out" | grep -q "no valid answer" && echo "  PASS the wrong-key sender gets no session ($(echo "$out" | grep -o 'no valid answer[^)]*)'))" || { echo "  FAIL wrong key was not refused"; echo "$out"; rc=1; }
echo "the honest sender after all that:"
out=$(PIPE_KEY=right-key-for-the-test timeout 60 ./pipe_udp send 127.0.0.1 9985 65536 json-log 2>&1)
echo "$out" | grep -q "delivered exactly" && echo "  PASS delivered exactly" || { echo "  FAIL"; echo "$out"; rc=1; }
kill $SP; [ $rc -eq 0 ] && echo "ALL PASS"; exit $rc
