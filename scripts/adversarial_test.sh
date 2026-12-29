#!/usr/bin/env bash
set -euo pipefail

BIN="$HOME/forkweb/target/release/forkweb"
REPO="/tmp/fw-adv-repo"
STORE="/tmp/fw-adv-store"
MOUNT="/tmp/fw-adv-mount"
PORT=9011
BASE_URL="http://127.0.0.1:$PORT"

rm -rf "$REPO" "$STORE" "$MOUNT"
mkdir -p "$REPO/fixtures" "$STORE" "$MOUNT"

# Build a realistic multi-file state directory (114.1 MB SQLite DB + nested fixtures + obsolete file)
ln /tmp/fw-test/state.db "$REPO/state.db"
printf '{"env":"staging","version":1}\n' > "$REPO/fixtures/config.json"
printf 'delete-me-in-fork1\n' > "$REPO/obsolete.txt"

# Start a threaded HTTP/1.1 Range + PUT server with 30ms simulated WAN RTT on GET
python3 - "$STORE" "$PORT" << 'PY' &
import http.server, os, sys, time
os.chdir(sys.argv[1])
port = int(sys.argv[2])

class Srv(http.server.ThreadingHTTPServer):
    request_queue_size = 128
    allow_reuse_address = True

class H(http.server.SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_PUT(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        p = self.translate_path(self.path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(body)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
    def do_GET(self):
        time.sleep(0.030) # 30ms simulated WAN RTT
        p = self.translate_path(self.path)
        rng = self.headers.get("Range")
        if not rng:
            data = open(p, "rb").read()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            return
        s, e = map(int, rng.replace("bytes=", "").split("-"))
        with open(p, "rb") as f:
            f.seek(s)
            d = f.read(e - s + 1)
        self.send_response(206)
        self.send_header("Content-Length", str(len(d)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(d)
        except (BrokenPipeError, ConnectionResetError):
            pass
    def log_message(self, *a): pass
Srv(("127.0.0.1", port), H).serve_forever()
PY
SRV_PID=$!
trap 'kill $SRV_PID 2>/dev/null || true; umount -f "$MOUNT" 2>/dev/null || true' EXIT
sleep 0.5

echo "=== GATE 0: Wrap multi-file directory tree & upload via HTTP PUT ==="
"$BIN" wrap --state "$REPO" --out "$BASE_URL" -- false || true
ORIG_DB_SIZE=$(python3 -c "import json; print(json.load(open('$STORE/base.fw.json'))['files']['state.db']['size'])")

echo ""
echo "=== GATE 1 & 2: 30ms WAN RTT + EOF INSERT + mkdir/create/rename/remove + HTTP PUT push ==="
START_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
"$BIN" open "$BASE_URL/base.fw.json" --mount "$MOUNT" --exec "
set -e
test -f fixtures/config.json
test -f obsolete.txt
sqlite3 state.db '
BEGIN;
WITH RECURSIVE cnt(x) AS (SELECT 600001 UNION ALL SELECT x+1 FROM cnt WHERE x < 600500)
INSERT INTO events(id, payload) SELECT x, printf(\"EOF-GROWTH-%06d-\", x) || hex(zeroblob(200)) FROM cnt;
COMMIT;
'
mkdir -p notes
printf 'fixed-in-fork1\n' > notes/fix.txt
printf '{\"env\":\"fixed\",\"version\":2}\n' > fixtures/config.json.tmp
mv fixtures/config.json.tmp fixtures/config.json
rm obsolete.txt
$BIN push --out '$BASE_URL' --name fork1
"
END_MS=$(python3 -c 'import time; print(int(time.time()*1000))')
FORK1_DB_SIZE=$(python3 -c "import json; print(json.load(open('$STORE/fork1.fw.json'))['file_deltas']['state.db']['size'])")
echo "Elapsed under 30ms WAN RTT: $((END_MS - START_MS)) ms"
echo "DB grew: $ORIG_DB_SIZE -> $FORK1_DB_SIZE bytes"
test "$FORK1_DB_SIZE" -gt "$ORIG_DB_SIZE"

echo ""
echo "=== GATE 3: 3-Generation Multi-File Fork Chain (base -> fork1 -> fork2) ==="
"$BIN" open "$BASE_URL/fork1.fw.json" --mount "$MOUNT" --exec "
set -e
sqlite3 state.db \"UPDATE events SET payload = 'GEN-3-SETTLED' WHERE id = 499999;\"
$BIN push --out '$BASE_URL' --name fork2
"

"$BIN" open "$BASE_URL/fork2.fw.json" --mount "$MOUNT" --exec "
set -e
ROW_BASE=\$(sqlite3 state.db 'SELECT substr(payload, 1, 13) FROM events WHERE id = 42;')
ROW_FORK1=\$(sqlite3 state.db 'SELECT substr(payload, 1, 17) FROM events WHERE id = 600500;')
ROW_FORK2=\$(sqlite3 state.db 'SELECT payload FROM events WHERE id = 499999;')
CFG=\$(cat fixtures/config.json)
NOTE=\$(cat notes/fix.txt)
test ! -e obsolete.txt
echo \"  Layer 1 (base Merkle): \$ROW_BASE\"
echo \"  Layer 2 (fork1 EOF):   \$ROW_FORK1\"
echo \"  Layer 3 (fork2 delta): \$ROW_FORK2\"
echo \"  Renamed config:        \$CFG\"
echo \"  Created note:          \$NOTE\"
test \"\$ROW_BASE\" = 'event-payload'
test \"\$ROW_FORK1\" = 'EOF-GROWTH-600500'
test \"\$ROW_FORK2\" = 'GEN-3-SETTLED'
test \"\$NOTE\" = 'fixed-in-fork1'
echo \"\$CFG\" | grep -q '\"env\":\"fixed\"'
"

echo ""
echo "=== GATE 4A: Planted 1-Bit Tamper on Delta Blob (fork2.fw.blob) ==="
python3 -c "
p = '$STORE/fork2.fw.blob'
b = bytearray(open(p, 'rb').read())
b[100] ^= 0x01
open(p, 'wb').write(b)
"
if "$BIN" open "$BASE_URL/fork2.fw.json" --mount "$MOUNT" --exec "sqlite3 state.db 'SELECT payload FROM events WHERE id = 499999;'" 2>&1; then
  echo "FAIL: Tampered delta blob was NOT caught!"
  exit 1
else
  echo "PASS: Delta tamper deterministically caught and aborted."
fi

echo ""
echo "=== GATE 4B: Planted 1-Bit Tamper on Base Blob (base.fw.blob) ==="
python3 -c "
import json
m = json.load(open('$STORE/base.fw.json'))
off = m['files']['state.db']['base_page_start'] * 4096 + 200
p = '$STORE/base.fw.blob'
with open(p, 'r+b') as f:
    f.seek(off)
    b = f.read(1)
    f.seek(off)
    f.write(bytes([b[0] ^ 0x01]))
"
if "$BIN" open "$BASE_URL/base.fw.json" --mount "$MOUNT" --exec "sqlite3 state.db 'SELECT payload FROM events WHERE id = 42;'" 2>&1; then
  echo "FAIL: Tampered base blob was NOT caught!"
  exit 1
else
  echo "PASS: Base Merkle tamper deterministically caught and aborted."
fi

echo ""
echo "ALL MULTI-FILE + HTTP PUT + MERKLE KILL-GATES PASSED."
