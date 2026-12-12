#!/bin/sh
# autobahn.sh WSTEST OUT: runs the Autobahn test suite against both roles and prints the verdicts.
# WSTEST is the suite's `wstest`, which needs Python 2.7 (without docker: `micromamba create -n
# py27 -c conda-forge python=2.7 pip`, then that environment's `pip install autobahntestsuite`);
# OUT takes the reports. Cases 12 and 13 are permessage-deflate, which this crate does not offer.
# Expected: no FAILED; 6.4.3 and 6.4.4 NON-STRICT (text that is not UTF-8 fails at the end of its
# frame, not inside it); 7.1.6, 7.13.1 and 7.13.2 are INFORMATIONAL by the suite's own definition.
set -eu
wstest=$1
out=$(mkdir -p "$2" && cd "$2" && pwd)
cd "$(dirname "$0")"
testee=$(cargo test --release --test autobahn --no-run --message-format=json |
  sed -n 's/.*"executable":"\([^"]*autobahn-[^"]*\)".*/\1/p' | tail -1)

cat > "$out/fuzzingserver.json" <<JSON
{"url": "ws://127.0.0.1:9001", "outdir": "$out/client", "cases": ["*"],
 "exclude-cases": ["12.*", "13.*"], "exclude-agent-cases": {}}
JSON
cat > "$out/fuzzingclient.json" <<JSON
{"outdir": "$out/server", "servers": [{"agent": "wuhu_net", "url": "ws://127.0.0.1:9002"}],
 "cases": ["*"], "exclude-cases": ["12.*", "13.*"], "exclude-agent-cases": {}}
JSON

# Our client against the suite's server.
(cd "$out" && PYTHONUNBUFFERED=1 exec "$wstest" -m fuzzingserver -u 0 -s fuzzingserver.json) > "$out/fuzzingserver.log" 2>&1 &
suite=$!
until grep -q "Ok, will run" "$out/fuzzingserver.log" 2>/dev/null; do
  kill -0 $suite
  sleep 1
done
"$testee" --ignored --exact autobahn_client --nocapture > "$out/client.log" 2>&1
kill $suite
wait $suite 2>/dev/null || true

# The suite's client against our server.
rm -f "$out/stop"
WN_AUTOBAHN_STOP="$out/stop" "$testee" --ignored --exact autobahn_server --nocapture > "$out/server.log" 2>&1 &
ours=$!
until grep -q "listening on" "$out/server.log" 2>/dev/null; do
  kill -0 $ours
  sleep 1
done
(cd "$out" && PYTHONUNBUFFERED=1 "$wstest" -m fuzzingclient -s fuzzingclient.json) > "$out/fuzzingclient.log" 2>&1
touch "$out/stop"
wait $ours

for role in client server; do
  python3 - "$out/$role/index.json" "$role" <<'PY'
import collections, json, sys
cases = json.load(open(sys.argv[1]))["wuhu_net"]
count = collections.Counter((case["behavior"], case["behaviorClose"]) for case in cases.values())
print("our %s: %d cases" % (sys.argv[2], len(cases)))
for (behavior, close), number in sorted(count.items()):
    print("  %4d  %s (close: %s)" % (number, behavior, close))
for name, case in sorted(cases.items(), key=lambda item: [int(n) for n in item[0].split(".")]):
    if case["behavior"] not in ("OK", "INFORMATIONAL") or case["behaviorClose"] not in ("OK", "INFORMATIONAL"):
        print("  %s: %s (close: %s)" % (name, case["behavior"], case["behaviorClose"]))
PY
done
