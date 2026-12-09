#!/usr/bin/env bash
# End-to-end tests for the nocturne-kx CLI binary.
#
# Usage: cli_e2e.sh <path-to-nocturne-kx> [--pqc]
#
# Every check is hard: any unexpected success or failure exits non-zero.
set -euo pipefail

BIN="${1:?usage: cli_e2e.sh <nocturne-kx binary> [--pqc]}"
PQC="${2:-}"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/nocturne-e2e.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
export HOME="$WORK"   # keep the CLI's default ~/.nocturne state inside the sandbox

PASS=0
pass() { PASS=$((PASS + 1)); echo "  ok  - $1"; }
fail() { echo "  FAIL - $1" >&2; exit 1; }

# expect_fail <description> <pattern> <command...>
# The command must exit non-zero and its combined output must match <pattern>.
expect_fail() {
    local desc="$1" pattern="$2"; shift 2
    local out rc
    set +e
    out="$("$@" 2>&1)"; rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
        fail "$desc: command unexpectedly succeeded"
    fi
    if ! grep -qiE "$pattern" <<<"$out"; then
        echo "$out" >&2
        fail "$desc: output did not match /$pattern/"
    fi
    pass "$desc"
}

# expect_usage_error <description> <pattern> <command...>
# Like expect_fail, but the exit code must be 1 (a usage error).
expect_usage_error() {
    local desc="$1" pattern="$2"; shift 2
    local out rc
    set +e
    out="$("$@" 2>&1)"; rc=$?
    set -e
    if [ "$rc" -ne 1 ]; then
        echo "$out" >&2
        fail "$desc: exit code $rc, expected 1"
    fi
    if ! grep -qiE "$pattern" <<<"$out"; then
        echo "$out" >&2
        fail "$desc: output did not match /$pattern/"
    fi
    pass "$desc"
}

# flip_byte <file> <offset>: XOR one byte with 0x01 in place.
flip_byte() {
    python3 - "$1" "$2" <<'PY'
import sys
path, off = sys.argv[1], int(sys.argv[2])
data = bytearray(open(path, "rb").read())
data[off] ^= 0x01
open(path, "wb").write(bytes(data))
PY
}

echo "== nocturne-kx CLI end-to-end tests =="

# ---------------------------------------------------------------- demos
"$BIN" dr-demo >dr.out 2>&1 || { cat dr.out; fail "dr-demo exit code"; }
grep -q "all decrypted and verified" dr.out || fail "dr-demo did not verify messages"
pass "dr-demo exchanges and verifies messages"
# The demo's ratchet is keyed without authentication and nothing has reviewed
# it: the demo must not pass for an authenticated session (NKX-AUD-007).
grep -qi "keyed from an unauthenticated X25519 exchange" dr.out \
    || fail "dr-demo must say its ratchet is keyed from an unauthenticated exchange"
grep -qi "has not been reviewed" dr.out || fail "dr-demo must say the Double Ratchet is not reviewed"
pass "dr-demo says it is unauthenticated and unreviewed"

"$BIN" hs-demo >/dev/null 2>&1 || fail "hs-demo"
pass "hs-demo completes"

# ---------------------------------------------------------------- CLI text (NKX-AUD-027)
# usage(), self-test and security-check must not claim more than the code does.
"$BIN" help >usage.out 2>&1 || true   # usage exits 1 by design
grep -qi "no forward secrecy" usage.out || fail "usage must say packets have no forward secrecy"
grep -qi "encrypt refuses --ratchet" usage.out || fail "usage must say encrypt refuses --ratchet"
grep -qF "[--ratchet]" usage.out && fail "usage still lists --ratchet as an encrypt option"
grep -qi "not a TPM" usage.out || fail "usage must say --tpm-counter is a plain file"
grep -qi "simple DH-based mixing step" usage.out && fail "usage still describes --ratchet as a ratchet"
pass "usage describes --ratchet and --tpm-counter as they are"

# A replay DB is bound only to its MAC key (NKX-AUD-004), and decrypt needs
# a pinned signer unless anonymous senders are allowed explicitly
# (NKX-AUD-006).
grep -qi "its own MAC key: a DB is bound only to its key" usage.out \
    || fail "usage must say every replay DB needs its own MAC key"
grep -qi "The sender must be authenticated" usage.out \
    || fail "usage must say decrypt requires an authenticated sender"
grep -qF -- "--allow-unauthenticated accepts packets from anyone" usage.out \
    || fail "usage must describe --allow-unauthenticated"
grep -qi "no signature in the packet is" usage.out \
    && fail "usage still says an unpinned decrypt checks no signature"
pass "usage states the replay-DB key rule and the sender rule"

# audit-log prints a fixed summary; it must claim only what the code does
# (NKX-AUD-019, NKX-AUD-027).
"$BIN" audit-log >auditlog.out 2>&1 || { cat auditlog.out; fail "audit-log exit code"; }
grep -q "XChaCha20-Poly1305" auditlog.out || fail "audit-log must name the AEAD the packets use"
grep -qi "decrypt requires a pinned signer" auditlog.out || fail "audit-log must say decrypt requires a pinned signer"
grep -qi "Sender authentication is opt-in" auditlog.out && fail "audit-log still says sender authentication is opt-in"
grep -qE "Key rotation enforcement|secure allocator|Double Ratchet scaffolding|ChaCha20-Poly1305 AEAD encryption" auditlog.out \
    && fail "audit-log still prints claims the code does not back"
pass "audit-log prints only what the build does and does not do"

"$BIN" self-test >selftest.out 2>&1 || { cat selftest.out; fail "self-test exit code"; }
grep -qi "ML-KEM, ML-DSA, HSMs and TLS are not exercised" selftest.out \
    || fail "self-test must say what it does not cover"
pass "self-test states its coverage"

NOCTURNE_HSM_PIN=0000 "$BIN" security-check >seccheck.out 2>&1 || fail "security-check exit code"
grep -q "NOCTURNE_HSM_PIN is set" seccheck.out \
    || fail "security-check must report the PIN variable the PKCS#11 adapter reads"
grep -q "HSM_SO_PIN" seccheck.out && fail "security-check reports a variable nothing reads"
pass "security-check reports the environment variables nocturne-kx reads"

# ---------------------------------------------------------------- keys
"$BIN" gen-receiver keys >/dev/null
"$BIN" gen-signer keys >/dev/null
"$BIN" gen-signer mallory >/dev/null
chmod 600 keys/*_sk.bin mallory/*_sk.bin
head -c 32 /dev/urandom >mac.key
printf 'The quick brown fox jumps over the lazy dog\n' >msg.txt

# ---------------------------------------------------------------- secret key files
# Secret keys are owner-only from the moment they exist (NKX-AUD-017): mode
# 0600 on POSIX, a protected DACL for the current user alone on Windows.
# Decrypted plaintext is written the same way (NC-10, below).
owner_only() {
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*)
            local acl
            acl="$(icacls "$(cygpath -w "$1")")" || return 1
            [ "$(grep -c ':(' <<<"$acl")" -eq 1 ] && ! grep -q '(I)' <<<"$acl" ;;
        *)  [ "$(stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1")" = "600" ] ;;
    esac
}
(umask 022 && "$BIN" gen-receiver perm >/dev/null && "$BIN" gen-signer perm >/dev/null) \
    || fail "key generation under umask 022"
for f in perm/receiver_x25519_sk.bin perm/sender_ed25519_sk.bin; do
    owner_only "$f" || fail "$f is readable by other users"
done
! owner_only perm/receiver_x25519_pk.bin || fail "public key unexpectedly restricted"
pass "secret key files are created owner-only, public keys are not"

# Regenerating over an old, world-readable key replaces the file instead of
# writing into it, and leaves no temporary file behind.
chmod 644 perm/receiver_x25519_sk.bin
(umask 022 && "$BIN" gen-receiver perm >/dev/null) || fail "key regeneration"
owner_only perm/receiver_x25519_sk.bin || fail "regenerated secret key is readable by other users"
[ "$(ls perm | wc -l)" -eq 4 ] || fail "unexpected files in perm/: $(ls perm)"
pass "regenerating a key replaces a world-readable secret key file"

# security-check reads the real permissions: owner-only keys pass on every
# platform (on Windows it used to flag them all), a readable copy does not,
# and it reports the environment variables the CLI actually reads
# (Review CLI-9).
check_out="$(cd perm && NOCTURNE_HSM_PASSPHRASE=x "$BIN" security-check 2>&1)" || fail "security-check exit code"
for f in receiver_x25519_sk.bin sender_ed25519_sk.bin; do
    grep -q "$f can be read by its owner only" <<<"$check_out" \
        || { echo "$check_out" >&2; fail "security-check flags the owner-only $f"; }
done
grep -q "NOCTURNE_HSM_PASSPHRASE is set" <<<"$check_out" \
    || { echo "$check_out" >&2; fail "security-check ignores NOCTURNE_HSM_PASSPHRASE"; }
! grep -qE "HSM_SO_PIN|NOCTURNE_SECRET_KEY" <<<"$check_out" || fail "security-check reports variables nothing reads"
mkdir -p loose && cp perm/sender_ed25519_sk.bin loose/ && chmod 644 loose/sender_ed25519_sk.bin
check_out="$(cd loose && "$BIN" security-check 2>&1)" || fail "security-check exit code (loose)"
grep -q "sender_ed25519_sk.bin is not owner-only" <<<"$check_out" \
    || { echo "$check_out" >&2; fail "security-check misses a readable key file"; }
pass "security-check reports real permissions and the variables the CLI reads"

# A directory that refuses new entries while its key files stay writable:
# regenerating fails before either file changes, so the old pair still
# works. It used to rewrite the public key in place first (Review CLI-7).
lock_dir() {   # lock_dir <dir> on|off: refuse (or allow again) new entries
    case "$(uname -s)" in
        MINGW*|MSYS*|CYGWIN*)
            if [ "$2" = on ]; then
                MSYS_NO_PATHCONV=1 icacls "$(cygpath -w "$1")" /deny "$USERNAME:(WD)" >/dev/null
            else
                MSYS_NO_PATHCONV=1 icacls "$(cygpath -w "$1")" /remove:d "$USERNAME" >/dev/null
            fi ;;
        *)  if [ "$2" = on ]; then chmod 555 "$1"; else chmod 755 "$1"; fi ;;
    esac
}
if [ "$(id -u)" -eq 0 ]; then
    echo "  skip - root ignores directory permissions"
else
    "$BIN" gen-receiver locked >/dev/null
    pair_before="$(cksum locked/receiver_x25519_pk.bin locked/receiver_x25519_sk.bin)"
    lock_dir locked on
    set +e
    regen_out="$("$BIN" gen-receiver locked 2>&1)"; regen_rc=$?
    set -e
    lock_dir locked off
    [ "$regen_rc" -ne 0 ] || fail "gen-receiver succeeded in a directory that refuses new files"
    [ "$(cksum locked/receiver_x25519_pk.bin locked/receiver_x25519_sk.bin)" = "$pair_before" ] \
        || { echo "$regen_out" >&2; fail "a failed gen-receiver changed the key pair"; }
    "$BIN" encrypt --rx-pk locked/receiver_x25519_pk.bin --in msg.txt --out lk.bin >/dev/null
    "$BIN" decrypt --rx-pk locked/receiver_x25519_pk.bin --rx-sk locked/receiver_x25519_sk.bin \
        --allow-unauthenticated --in lk.bin --out lk.txt >/dev/null 2>&1 \
        || fail "the key pair left by a failed gen-receiver does not match"
    cmp -s msg.txt lk.txt || fail "locked-pair round trip mismatch"
    pass "a failed regeneration leaves the old key pair intact and matching"
fi

# ---------------------------------------------------------------- basic round trip
"$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --aad "ctx" --in msg.txt --out c1.bin >/dev/null
"$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --in c1.bin --out p1.txt >p1.out 2>p1.err \
    || { cat p1.out p1.err >&2; fail "unsigned decrypt with --allow-unauthenticated"; }
cmp -s msg.txt p1.txt || fail "unsigned round trip plaintext mismatch"
pass "unsigned X25519 round trip"

[ "$(head -c 1 c1.bin | od -An -tu1 | tr -d ' ')" = "4" ] || fail "wire version byte is not 4"
pass "packets carry wire version 4"

# ---------------------------------------------------------------- --ratchet (NKX-AUD-007)
# --ratchet never gave forward secrecy: its extra DH used the receiver's same
# long-term key. encrypt refuses it as a usage error and writes nothing, so a
# script that still passes it fails loudly instead of believing it got more.
rm -f rt.bin
expect_usage_error "encrypt --ratchet is refused" "ratchet.*removed.*never provided forward secrecy" \
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --ratchet --in msg.txt --out rt.bin
[ ! -e rt.bin ] || fail "a refused encrypt --ratchet created its output file"
printf 'old output\n' >rt.bin
expect_usage_error "encrypt --ratchet is refused when --out exists" "NKX-AUD-007" \
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --in msg.txt --out rt.bin --ratchet
[ "$(cat rt.bin)" = "old output" ] || fail "a refused encrypt --ratchet changed an existing output file"
pass "a refused --ratchet creates no output file and leaves an existing one untouched"

# ---------------------------------------------------------------- global options
# Global options work before the subcommand as well as after it (NKX-AUD-019).
"$BIN" --audit-log "$WORK/audit.jsonl" encrypt --rx-pk keys/receiver_x25519_pk.bin \
    --in msg.txt --out g1.bin >/dev/null || fail "global option before encrypt"
"$BIN" --audit-log "$WORK/audit.jsonl" decrypt --rx-pk keys/receiver_x25519_pk.bin \
    --rx-sk keys/receiver_x25519_sk.bin --allow-unauthenticated --in g1.bin --out g1.txt \
    >/dev/null 2>&1 || fail "global option before decrypt"
cmp -s msg.txt g1.txt || fail "round trip with a leading global option: plaintext mismatch"
"$BIN" --audit-log "$WORK/audit.jsonl" gen-signer gsig >/dev/null && [ -s gsig/sender_ed25519_sk.bin ] \
    || fail "global option before gen-signer"
"$BIN" --audit-log "$WORK/audit.jsonl" memory-stats >/dev/null || fail "global option before memory-stats"
"$BIN" --tpm-counter tpm.ctr replay-db-init --replay-db tpm.db --mac-key mac.key >/dev/null \
    && [ -s tpm.db ] && [ -s tpm.ctr ] || fail "--tpm-counter before replay-db-init"
pass "global options are accepted before the subcommand"

# ---------------------------------------------------------------- TLS transport
# A client that does not speak TLS must not end tls-recv (NKX-AUD-011), and
# tls-send verifies the receiver even without --ca (NKX-AUD-012).
tls_probe="$("$BIN" tls-send 2>&1 || true)"
if grep -q "built without the TLS transport" <<<"$tls_probe"; then
    echo "  skip - TLS transport not built"
elif ! command -v openssl >/dev/null 2>&1; then
    echo "  skip - openssl CLI not found"
else
    # The MSYS variables stop Windows shells from rewriting "/CN=..." as a path.
    MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
        openssl req -x509 -newkey ed25519 -keyout tls_key.pem -out tls_cert.pem -days 1 \
        -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        >/dev/null 2>&1 || fail "openssl could not create a test certificate"

    # start_tls_recv <out>: runs tls-recv on a free port (sets port, rx_pid).
    # The first connection to get through sends HTTP instead of a ClientHello.
    start_tls_recv() {
        local bad_sent=""
        for _ in 1 2 3 4 5; do  # a random port can be taken: try another
            port=$((20000 + RANDOM % 40000))
            "$BIN" tls-recv --bind 127.0.0.1 --port "$port" --cert tls_cert.pem \
                --key tls_key.pem --out "$1" >"$1.out" 2>"$1.err" &
            rx_pid=$!
            for _ in $(seq 100); do
                if ( exec 3<>"/dev/tcp/127.0.0.1/$port" && printf 'GET / HTTP/1.0\r\n\r\n' >&3 ) 2>/dev/null; then
                    bad_sent=1; break
                fi
                kill -0 "$rx_pid" 2>/dev/null || break
                sleep 0.1
            done
            [ -n "$bad_sent" ] && return 0
            kill "$rx_pid" 2>/dev/null || true
            wait "$rx_pid" 2>/dev/null || true
        done
        fail "could not start tls-recv"
    }

    start_tls_recv rx1.bin
    if ! "$BIN" tls-send --host 127.0.0.1 --port "$port" --ca tls_cert.pem --sni localhost \
            --in c1.bin >/dev/null 2>&1; then
        kill "$rx_pid" 2>/dev/null || true
        cat rx1.bin.err >&2
        fail "tls-send after a client that does not speak TLS"
    fi
    wait "$rx_pid" || { cat rx1.bin.err >&2; fail "tls-recv exit code"; }
    cmp -s c1.bin rx1.bin || fail "tls-recv wrote a different packet"
    grep -q "dropped a connection" rx1.bin.err || fail "tls-recv did not report the bad client"
    pass "tls-recv survives a client that does not speak TLS"
    # tls-recv stages --out like decrypt does: a new owner-only file (NC-10).
    owner_only rx1.bin || fail "tls-recv output is readable by other users"
    pass "tls-recv writes an owner-only output file"

    # The self-signed certificate is in no system trust store.
    start_tls_recv rx2.bin
    expect_fail "tls-send without --ca rejects an untrusted receiver" \
        "certificate verify failed|self-signed" \
        "$BIN" tls-send --host 127.0.0.1 --port "$port" --in c1.bin
    if ! "$BIN" tls-send --host 127.0.0.1 --port "$port" --insecure-skip-verify \
            --in c1.bin >tls_send.out 2>&1; then
        kill "$rx_pid" 2>/dev/null || true
        cat tls_send.out >&2
        fail "tls-send --insecure-skip-verify"
    fi
    wait "$rx_pid" || { cat rx2.bin.err >&2; fail "tls-recv exit code (second run)"; }
    cmp -s c1.bin rx2.bin || fail "tls-recv wrote a different packet (second run)"
    grep -q "NOT verified" tls_send.out || fail "tls-send --insecure-skip-verify did not warn"
    pass "tls-send --insecure-skip-verify is the only way past verification"

    # A client that completes the handshake and then holds the connection
    # (silent, or sending valid frames that are not DATA) used to keep
    # tls-recv for as long as it liked, so a sender queued behind it timed
    # out after its 10 s handshake limit. Each connection now has 8 s in
    # all and 4 frames (Review TLS-1 / XC-1).
    cat >tls_hold.py <<'PY'
import socket, ssl, struct, sys
port, mode = int(sys.argv[1]), sys.argv[2]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port))) as s:
    print("connected", flush=True)
    if mode == "chatty":  # six in-sequence ACK frames, each behind its length
        for seq in range(1, 7):
            s.sendall(struct.pack(">I", 22) + struct.pack("<BBIQQ", 3, 0, 7, seq, 0))
    s.settimeout(40)
    try:
        while s.recv(4096):  # until tls-recv hangs up
            pass
    except OSError:
        pass
PY
    for mode in silent chatty; do
        start_tls_recv "rx_$mode.bin"
        python3 tls_hold.py "$port" "$mode" >"hold_$mode.out" 2>&1 &
        hold_pid=$!
        for _ in $(seq 100); do
            grep -q connected "hold_$mode.out" 2>/dev/null && break
            sleep 0.1
        done
        grep -q connected "hold_$mode.out" || { cat "hold_$mode.out" >&2; fail "tls_hold.py $mode did not connect"; }
        if ! "$BIN" tls-send --host 127.0.0.1 --port "$port" --ca tls_cert.pem --sni localhost \
                --in c1.bin >"send_$mode.out" 2>&1; then
            kill "$rx_pid" "$hold_pid" 2>/dev/null || true
            cat "send_$mode.out" "rx_$mode.bin.err" >&2
            fail "tls-send behind a $mode client"
        fi
        wait "$rx_pid" || { cat "rx_$mode.bin.err" >&2; fail "tls-recv exit code ($mode client)"; }
        wait "$hold_pid" 2>/dev/null || true
        cmp -s c1.bin "rx_$mode.bin" || fail "tls-recv wrote a different packet ($mode client)"
    done
    grep -q "connection time limit" rx_silent.bin.err || fail "tls-recv did not report the silent client"
    grep -q "frames without a packet" rx_chatty.bin.err || fail "tls-recv did not report the chatty client"
    pass "tls-recv limits each connection, so a sender behind a stalling client gets through"

    # Delivery follows the frame sequence (NKX-AUD-014): a duplicate, a frame
    # that skips ahead and a second packet must not replace the first packet.
    start_tls_recv rx3.bin
    if ! python3 - "$port" tls_cert.pem >tls_frames.out 2>&1 <<'PY'
import socket, ssl, struct, sys

port, ca = int(sys.argv[1]), sys.argv[2]

def frame(ftype, seq, payload=b""):  # 4-byte BE length, then the frame
    body = struct.pack("<BBIQ", ftype, 0, 7, seq) + payload
    return struct.pack(">I", len(body)) + body

def data(seq, ct):
    return frame(2, seq, struct.pack("<II", 0, len(ct)) + ct)

def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            sys.exit("receiver closed the connection early")
        buf += chunk
    return buf

ctx = ssl.create_default_context(cafile=ca)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection(("127.0.0.1", port), timeout=20) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as s:
        sent = [(data(1, b"first packet"), 3),   # in sequence: ACK
                (data(1, b"duplicate"), 3),      # seq 1 again: ACK, not delivered
                (data(3, b"skips ahead"), 4),    # seq 2 missing: NAK, not delivered
                (data(2, b"second packet"), 3)]  # in sequence, but not the first packet
        for f, want in sent:
            s.sendall(f)
            reply = recv_exact(s, struct.unpack(">I", recv_exact(s, 4))[0])
            if reply[0] != want:
                sys.exit("unexpected reply frame type %d (wanted %d)" % (reply[0], want))
        s.sendall(frame(5, 3))  # CLOSE
PY
    then
        kill "$rx_pid" 2>/dev/null || true
        cat tls_frames.out rx3.bin.err >&2
        fail "TLS client sending out-of-sequence frames"
    fi
    wait "$rx_pid" || { cat rx3.bin.err >&2; fail "tls-recv exit code (third run)"; }
    printf 'first packet' >rx3.expected
    cmp -s rx3.expected rx3.bin || fail "tls-recv did not keep the first packet"
    grep -q "ignored a further DATA frame" rx3.bin.err || fail "tls-recv did not report the second packet"
    pass "tls-recv delivers only in-sequence frames and keeps the first packet"
fi

# ---------------------------------------------------------------- header authentication
# Header layout: 0 version | 1 flags | 2..5 rotation_id | 6..37 eph_pk |
#                38..61 nonce | 62..69 counter
for spec in "2:rotation_id" "40:nonce" "62:counter" "69:counter-msb" "10:eph_pk"; do
    off="${spec%%:*}"; name="${spec#*:}"
    cp c1.bin t.bin
    flip_byte t.bin "$off"
    expect_fail "tampered $name is rejected" "AeadAuthFailed" \
        "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
        --allow-unauthenticated --in t.bin --out t.txt
done
cp c1.bin t.bin
flip_byte t.bin $(( $(stat -c%s c1.bin) - 1 ))
expect_fail "tampered ciphertext tag is rejected" "AeadAuthFailed" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --in t.bin --out t.txt
[ ! -s t.txt ] || fail "plaintext written for a rejected packet"
pass "no plaintext output on rejection"

# ---------------------------------------------------------------- rotation ids
# Rotation ids are whole unsigned 32-bit numbers; anything else is a usage
# error. std::stoul took "-1" and "7x", and wrapped 4294967301 to 5 on LP64,
# which silently lowered the --min-rotation floor (Review CLI-8).
"$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --rotation-id 7 --in msg.txt --out rot7.bin >/dev/null
"$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --min-rotation 7 --in rot7.bin --out rot7.txt >/dev/null 2>&1 \
    || fail "--min-rotation 7 on a rotation-7 packet"
expect_fail "a packet below --min-rotation is rejected" "RotationStale" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --min-rotation 8 --in rot7.bin --out t.txt
for bad in 4294967301 4294967296 -1 7x abc; do
    expect_usage_error "--min-rotation $bad is refused" "invalid --min-rotation" \
        "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
        --allow-unauthenticated --min-rotation "$bad" --in rot7.bin --out t.txt
    expect_usage_error "--rotation-id $bad is refused" "invalid --rotation-id" \
        "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --rotation-id "$bad" --in msg.txt --out t.bin
done

# Wrong receiver key
"$BIN" gen-receiver other >/dev/null
expect_fail "wrong receiver key is rejected" "AeadAuthFailed" \
    "$BIN" decrypt --rx-pk other/receiver_x25519_pk.bin --rx-sk other/receiver_x25519_sk.bin \
    --allow-unauthenticated --in c1.bin --out t.txt

# ---------------------------------------------------------------- signatures
"$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" \
    --in msg.txt --out s1.bin >/dev/null
"$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out ps1.txt >ps1.out
cmp -s msg.txt ps1.txt || fail "signed round trip plaintext mismatch"
pass "signed round trip"

expect_fail "unsigned packet rejected when a signer is pinned" "signature" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --expect-signer keys/sender_ed25519_pk.bin --in c1.bin --out t.txt
# A packet signed by a different key: see the sender authentication checks.

# ---------------------------------------------------------------- sender authentication (NKX-AUD-006)
# decrypt requires a pinned signer by default. --allow-unauthenticated takes
# packets from anyone, but still refuses a signature that does not verify, a
# stripped one and one without a signer binding (NC-12).
# fingerprint <file>: BLAKE2b-256 of a key file, as `b2sum -l 256` prints it.
fingerprint() {
    python3 -c 'import hashlib, sys; print(hashlib.blake2b(open(sys.argv[1], "rb").read(), digest_size=32).hexdigest())' "$1"
}
# edit_packet <in> <out> <python statements on bytearray d>
edit_packet() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
exec(sys.argv[3])
open(sys.argv[2], "wb").write(bytes(d))
PY
}
dec_x25519() {   # dec_x25519 <args...>: decrypt with the main receiver keys
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin "$@"
}

[ "$(tail -n 1 ps1.out)" = "sender: Ed25519 (--expect-signer) key fingerprint $(fingerprint keys/sender_ed25519_pk.bin) (pinned, signature verified)" ] \
    || { cat ps1.out >&2; fail "a pinned decrypt must end with the verified signer's fingerprint"; }
grep -q "sender: UNAUTHENTICATED" ps1.out && fail "a pinned decrypt printed UNAUTHENTICATED"
pass "a pinned decrypt reports the verified signer's fingerprint last"

# No pin and no --allow-unauthenticated: a usage error before anything is
# read, no output file, and an existing --out left as it was.
rm -f nopin.txt
expect_usage_error "decrypt without a pinned signer is refused" "requires an authenticated sender" \
    dec_x25519 --in c1.bin --out nopin.txt
[ ! -e nopin.txt ] || fail "a refused decrypt created its output file"
printf 'old output\n' >keep.txt
cp keep.txt keep.orig
expect_usage_error "decrypt without a pinned signer is refused when --out exists" "requires an authenticated sender" \
    dec_x25519 --in s1.bin --out keep.txt
cmp -s keep.orig keep.txt || fail "a refused decrypt changed an existing output file"
expect_usage_error "--allow-unauthenticated cannot be combined with a pin" "cannot be combined" \
    dec_x25519 --allow-unauthenticated --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out keep.txt
cmp -s keep.orig keep.txt || fail "a refused decrypt changed an existing output file"
pass "without a pin decrypt is refused and writes nothing"

# --allow-unauthenticated: warns on stderr, says UNAUTHENTICATED last, and
# reports no identity even for a valid signature by an unpinned key.
grep -qi "WARN: --allow-unauthenticated" p1.err || { cat p1.err >&2; fail "--allow-unauthenticated did not warn"; }
[ "$(tail -n 1 p1.out)" = "sender: UNAUTHENTICATED" ] || { cat p1.out >&2; fail "anonymous decrypt must end with sender: UNAUTHENTICATED"; }
dec_x25519 --allow-unauthenticated --in s1.bin --out anon_s1.txt >anon_s1.out 2>/dev/null \
    || fail "--allow-unauthenticated must accept a valid signature by an unpinned key"
cmp -s msg.txt anon_s1.txt || fail "anonymous decrypt of a signed packet: plaintext mismatch"
[ "$(tail -n 1 anon_s1.out)" = "sender: UNAUTHENTICATED" ] || fail "an unpinned signer was reported as the sender"
grep -q "fingerprint" anon_s1.out && fail "an unpinned signer's key was reported"
pass "--allow-unauthenticated accepts anonymous packets and claims nothing about the sender"

# Signature layout of s1.bin: the 64-byte Ed25519 signature ends the packet,
# flag 0x01 in byte 1 announces it, flag 0x10 binds the signer (in the AEAD)
# with the signer's public key in bytes 70-101.
edit_packet s1.bin s1_badsig.bin 'd[-10] ^= 0x01'
edit_packet s1.bin s1_stripped.bin 'del d[-64:]; d[1] &= 0xFE'
edit_packet c1.bin c1_added.bin 'd[1] |= 0x01; d += open("s1.bin", "rb").read()[-64:]'
expect_fail "an invalid signature is refused with --allow-unauthenticated" "SignatureVerifyFailed" \
    dec_x25519 --allow-unauthenticated --in s1_badsig.bin --out keep.txt
expect_fail "a stripped signature is refused with --allow-unauthenticated" "SignatureMissing" \
    dec_x25519 --allow-unauthenticated --in s1_stripped.bin --out keep.txt
expect_fail "a signature without a signer binding is refused with --allow-unauthenticated" "SignerBindingMismatch" \
    dec_x25519 --allow-unauthenticated --in c1_added.bin --out keep.txt
expect_fail "a stripped signature is refused under the pin" "SignatureMissing" \
    dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1_stripped.bin --out keep.txt
cmp -s keep.orig keep.txt || fail "a rejected packet changed an existing output file"
pass "invalid, stripped and unbound signatures are refused and leave --out untouched"

# A packet that another key signed, pinned with a key from gen-signer that
# did not sign it. The signature verifies under the key bound in the packet,
# so the error names that key and the pinned one by the fingerprint of the
# sender line. It exits 2 like any rejected packet and writes nothing: not
# a new --out, not over an existing one, no temporary file.
other_signer_err="ERR: UnexpectedSigner: the packet is signed by Ed25519 key $(fingerprint keys/sender_ed25519_pk.bin), not by the pinned key $(fingerprint mallory/sender_ed25519_pk.bin)"
rm -f other.txt
for target in other.txt keep.txt; do
    set +e
    out="$(dec_x25519 --expect-signer mallory/sender_ed25519_pk.bin --in s1.bin --out "$target" 2>&1)"; rc=$?
    set -e
    [ "$rc" -eq 2 ] || { echo "$out" >&2; fail "a packet signed by another key: exit code $rc, expected 2"; }
    [ "$out" = "$other_signer_err" ] || { echo "$out" >&2; fail "a packet signed by another key must name both keys"; }
done
[ ! -e other.txt ] || fail "a packet signed by another key created --out"
cmp -s keep.orig keep.txt || fail "a packet signed by another key changed an existing --out"
[ "$(ls -A | grep -c '\.tmp-' || true)" -eq 0 ] || fail "a packet signed by another key left a temporary file behind"
pass "a packet signed by another key names both keys and writes nothing"

# One bit flipped in it (in the signer binding, the ciphertext or the
# signature) and no key signed it: SignatureVerifyFailed under the other
# key's pin and under its own, never UnexpectedSigner.
for flip in 'd[75] ^= 0x01' 'd[-70] ^= 0x01' 'd[-10] ^= 0x01'; do
    edit_packet s1.bin s1_flip.bin "$flip"
    for pin in mallory keys; do
        set +e
        out="$(dec_x25519 --expect-signer "$pin/sender_ed25519_pk.bin" --in s1_flip.bin --out other.txt 2>&1)"; rc=$?
        set -e
        [ "$rc" -eq 2 ] && [ "$out" = "ERR: SignatureVerifyFailed: signature verification failed" ] \
            || { echo "$out" >&2; fail "$flip under the $pin pin: exit code $rc, expected SignatureVerifyFailed (2)"; }
    done
done
[ ! -e other.txt ] || fail "a corrupted packet created --out"
pass "with one bit flipped, a packet signed by another key is SignatureVerifyFailed, never UnexpectedSigner"

# ---------------------------------------------------------------- plaintext output (NC-10)
# The plaintext goes to a new owner-only file next to --out, which replaces
# --out only once everything else succeeded. Nothing partial, no temporary
# file and no consumed replay counter is left by a failure.
no_temp_files() {   # no_temp_files <dir>: no staged "<name>.tmp-*" file was left
    [ "$(ls -A "$1" | grep -c '\.tmp-' || true)" -eq 0 ]
}
(umask 022 && dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out own.txt >/dev/null) \
    || fail "decrypt under umask 022"
owner_only own.txt || fail "decrypted plaintext is readable by other users"
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) echo "  skip - mode 0600 is checked on POSIX only (the owner-only ACL was checked above)" ;;
    *) [ "$(stat -c %a own.txt 2>/dev/null || stat -f %Lp own.txt)" = "600" ] || fail "decrypted plaintext is not mode 0600" ;;
esac
printf 'readable\n' >loose.txt
chmod 644 loose.txt
dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out loose.txt >/dev/null \
    || fail "decrypt over an existing file"
cmp -s msg.txt loose.txt || fail "decrypt over an existing file: plaintext mismatch"
owner_only loose.txt || fail "decrypt wrote into a readable file instead of replacing it"
no_temp_files . || fail "decrypt left a temporary file behind"
pass "decrypted plaintext is owner-only, also when it replaces an existing file"

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) echo "  skip - symlinks at --out are checked on POSIX only" ;;
    *)
        printf 'victim\n' >victim.txt
        ln -sf victim.txt link.txt
        dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out link.txt >/dev/null \
            || fail "decrypt to a symlink"
        [ "$(cat victim.txt)" = "victim" ] || fail "decrypt wrote through a symlink at --out"
        [ ! -L link.txt ] && cmp -s msg.txt link.txt || fail "decrypt did not replace the symlink at --out"
        pass "a symlink at --out is replaced, not followed"
        ;;
esac

expect_fail "decrypt to a missing directory fails" "missing-dir" \
    dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out missing-dir/p.txt
[ ! -e missing-dir ] || fail "decrypt created the missing directory"
expect_fail "decrypt to a directory fails" "directory" \
    dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out keys
pass "a decrypt whose output cannot be written fails and leaves nothing behind"

# No rename can replace a device: a usage error before any file is read,
# and nothing is created. Windows resolves a bare CON to the console;
# /dev/stdout links to whatever standard output is.
before="$(ls -A)"
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        expect_usage_error "decrypt to CON is refused" "must be a regular file or a new name.*reserved device name" \
            dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out CON
        ;;
    *)
        expect_usage_error "decrypt to /dev/stdout is refused" "must be a regular file or a new name" \
            dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out /dev/stdout
        ! ls -A /dev | grep -q 'stdout\.tmp-' || fail "a decrypt to /dev/stdout created a file in /dev"
        ;;
esac
[ "$(ls -A)" = "$before" ] || fail "a decrypt to a device created a file: $(ls -A | grep -vxF "$before")"
pass "a device at --out is refused and nothing is created"

# A stream of a file is refused up front too, also when it is named through
# the device namespace (\\.\C:\dir\file:stream): staging used to create the
# stream there, where whoever can read the file can read it.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        printf 'base\n' >base.txt
        cp base.txt base.orig
        before="$(ls -A)"
        for target in 'base.txt:s' "\\\\.\\$(cygpath -w "$PWD")\\base.txt:s"; do
            expect_usage_error "decrypt to the stream $target is refused" \
                "must be a regular file or a new name.*alternate data stream" \
                dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --in s1.bin --out "$target"
        done
        cmp -s base.orig base.txt || fail "a refused decrypt to a stream changed the file"
        [ "$(ls -A)" = "$before" ] || fail "a decrypt to a stream created a file: $(ls -A | grep -vxF "$before")"
        pass "a stream at --out is refused and nothing is created"
        ;;
    *) echo "  skip - alternate data streams are a Windows feature" ;;
esac

# ---------------------------------------------------------------- FileHSM passphrase
# The passphrase reaches FileHSM in-process, never through the environment
# (NKX-AUD-017). --hsm-pass-file reads the first line of a file, or of
# standard input for '-'; --hsm-pass still works but warns.
printf 'correct horse battery staple\n' >hsm.pass
sign_with_pass() {   # sign_with_pass <out> <passphrase options...>
    local out="$1"; shift
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin \
        --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" --in msg.txt --out "$out" "$@"
}
sign_with_pass hp1.bin --hsm-pass-file hsm.pass >/dev/null || fail "--hsm-pass-file <file>"
sign_with_pass hp2.bin --hsm-pass-file - <hsm.pass >/dev/null || fail "--hsm-pass-file - (standard input)"
out="$(sign_with_pass hp3.bin --hsm-pass hunter2 2>&1)" || fail "--hsm-pass must keep working"
grep -qi "deprecated" <<<"$out" || fail "--hsm-pass printed no deprecation warning"
for f in hp1.bin hp2.bin hp3.bin; do
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
        --expect-signer keys/sender_ed25519_pk.bin --in "$f" --out "$f.txt" >/dev/null \
        || fail "$f does not verify"
done
pass "--hsm-pass-file works; --hsm-pass still works and warns"
head -c 5000 /dev/zero | tr '\0' x >big.pass
expect_fail "an oversized passphrase file is refused" "4096-byte limit" \
    sign_with_pass t.bin --hsm-pass-file big.pass
expect_fail "two passphrase sources are refused" "passphrase once" \
    sign_with_pass t.bin --hsm-pass-file hsm.pass --hsm-pass x

# '-' takes only the passphrase line: a plaintext piped after it is encrypted
# whole (Review CLI-2 / XC-8). A file redirected to standard input cannot be
# read again by name without its first line, so that is refused.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) echo "  skip - a native Windows binary has no /dev/stdin" ;;
    *)
        sign_from_stdin() {   # sign_from_stdin <out>: passphrase, then plaintext, on stdin
            "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin \
                --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" \
                --hsm-pass-file - --in /dev/stdin --out "$1"
        }
        { cat hsm.pass; cat msg.txt; } | sign_from_stdin hp4.bin >/dev/null \
            || fail "--hsm-pass-file - with --in /dev/stdin"
        "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
            --expect-signer keys/sender_ed25519_pk.bin --in hp4.bin --out hp4.txt >/dev/null \
            || fail "hp4.bin does not verify"
        cmp -s msg.txt hp4.txt || fail "the plaintext piped after the passphrase was not encrypted whole"
        pass "--hsm-pass-file - leaves the rest of standard input to --in /dev/stdin"
        cat hsm.pass msg.txt >pass_and_msg
        expect_fail "--in /dev/stdin is refused on a redirected file that gave the passphrase" \
            "standard input is redirected" sign_from_stdin t.bin <pass_and_msg
        ;;
esac

# ---------------------------------------------------------------- replay protection
# A replay DB must be created explicitly (NKX-AUD-004): a missing one is refused.
expect_fail "decrypt refuses a replay DB that was never initialised" "not found.*replay-db-init" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --expect-signer keys/sender_ed25519_pk.bin --replay-db rx.db --mac-key mac.key --in c1.bin --out t.txt
for db in rx tx otx mtx; do
    "$BIN" replay-db-init --replay-db "$db.db" --mac-key mac.key >/dev/null || fail "replay-db-init $db.db"
done
pass "replay DBs initialised explicitly"
expect_fail "replay-db-init refuses to overwrite an existing DB" "already exists" \
    "$BIN" replay-db-init --replay-db rx.db --mac-key mac.key

expect_usage_error "replay DB without a pinned signer is refused" "needs an authenticated sender" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --replay-db rx.db --mac-key mac.key --in c1.bin --out t.txt

for i in 1 2 3; do
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin \
        --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" \
        --replay-db tx.db --mac-key mac.key --in msg.txt --out "r$i.bin" >/dev/null
done
dec_replay() {
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
        --expect-signer keys/sender_ed25519_pk.bin --replay-db rx.db --mac-key mac.key \
        --in "$1" --out "$2"
}

# A packet with a VALID signature from the pinned signer but an AEAD tag
# that does not verify for this receiver (it was encrypted to another
# receiver) and a high counter (5) must be rejected without advancing the
# counter: the later counter-1 packet must still be accepted.
for i in 1 2 3 4 5; do
    "$BIN" encrypt --rx-pk other/receiver_x25519_pk.bin \
        --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" \
        --replay-db otx.db --mac-key mac.key --in msg.txt --out "o$i.bin" >/dev/null
done
expect_fail "signed packet failing AEAD is rejected" "AeadAuthFailed" dec_replay o5.bin t.txt
[ ! -s t.txt ] || fail "plaintext written for an AEAD-rejected packet"

# A corrupted packet is rejected at the signature check.
cp r3.bin r3bad.bin
flip_byte r3bad.bin $(( $(stat -c%s r3bad.bin) - 70 ))   # inside the signed ciphertext region
expect_fail "corrupted signed packet rejected" "SignatureVerifyFailed" dec_replay r3bad.bin t.txt

dec_replay r1.bin pr1.txt >/dev/null || fail "first delivery of r1 (counter must not have been burned)"
cmp -s msg.txt pr1.txt || fail "replay-protected plaintext mismatch"
pass "first delivery accepted"
expect_fail "replayed packet rejected" "replay" dec_replay r1.bin t.txt
dec_replay r3.bin pr3.txt >/dev/null || fail "r3 must still be accepted after the forged attempt"
pass "counter not advanced by the rejected packet"
expect_fail "older counter rejected after a newer one" "replay" dec_replay r2.bin t.txt
expect_fail "replay rejected after process restart (persisted DB)" "replay" dec_replay r3.bin t.txt

# The counter is recorded only once the plaintext is safely on disk (NC-10):
# a decrypt whose output cannot be written leaves the packet acceptable.
for i in 4 5 6; do
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin \
        --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" \
        --replay-db tx.db --mac-key mac.key --in msg.txt --out "r$i.bin" >/dev/null
done
expect_fail "decrypt to a missing directory fails" "missing-dir" dec_replay r4.bin missing-dir/pr4.txt
dec_replay r4.bin pr4.txt >/dev/null || fail "a failed write consumed the replay counter"
cmp -s msg.txt pr4.txt || fail "replay-protected plaintext mismatch after a failed write"
expect_fail "the packet is a replay once its plaintext was written" "replay" dec_replay r4.bin t.txt
if [ "$(id -u)" -eq 0 ]; then
    echo "  skip - root ignores directory permissions"
else
    mkdir -p ro
    lock_dir ro on
    set +e
    ro_out="$(dec_replay r5.bin ro/pr5.txt 2>&1)"; ro_rc=$?
    set -e
    lock_dir ro off
    [ "$ro_rc" -ne 0 ] || fail "decrypt into a directory that refuses new files succeeded"
    [ -z "$(ls -A ro)" ] || { echo "$ro_out" >&2; fail "a failed decrypt left a file in ro/: $(ls -A ro)"; }
    dec_replay r5.bin ro/pr5.txt >/dev/null || fail "a failed write into ro/ consumed the replay counter"
    cmp -s msg.txt ro/pr5.txt || fail "replay-protected plaintext mismatch after a refused write"
fi
pass "an output write failure leaves no file and does not consume the replay counter"

# An --out that cannot be replaced right now is refused after the plaintext
# is staged and before the counter is recorded: the staged file is removed,
# --out is untouched and the packet stays acceptable. The rename used to
# fail only after the commit, which lost the message. Windows refuses to
# replace a file with the read-only attribute; a POSIX rename replaces it.
case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        printf 'read-only\n' >ro_out.txt
        cp ro_out.txt ro_out.orig
        attrib +R "$(cygpath -w ro_out.txt)"
        set +e
        ro_out="$(dec_replay r6.bin ro_out.txt 2>&1)"; ro_rc=$?
        set -e
        attrib -R "$(cygpath -w ro_out.txt)"
        [ "$ro_rc" -eq 2 ] || { echo "$ro_out" >&2; fail "decrypt over a read-only --out: exit code $ro_rc, expected 2"; }
        grep -q "read-only" <<<"$ro_out" || { echo "$ro_out" >&2; fail "decrypt over a read-only --out did not say why"; }
        cmp -s ro_out.orig ro_out.txt || fail "a refused decrypt changed the read-only --out"
        no_temp_files . || fail "a decrypt refused after staging left its temporary file behind"
        dec_replay r6.bin pr6.txt >/dev/null || fail "a refused read-only --out consumed the replay counter"
        cmp -s msg.txt pr6.txt || fail "replay-protected plaintext mismatch after a refused --out"
        pass "a read-only --out is refused before the replay counter is recorded"
        ;;
    *) echo "  skip - a read-only --out is refused on Windows only (a POSIX rename replaces it)" ;;
esac

# Signer binding: a second signer writing to the same receiver DB has its own
# counter (its counter-1 packet is accepted after the first signer reached 3),
# and each signer's replays are still rejected.
"$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin \
    --sign-hsm-uri "file://$WORK/mallory/sender_ed25519_sk.bin" \
    --replay-db mtx.db --mac-key mac.key --in msg.txt --out m1.bin >/dev/null
dec_as_mallory() {
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
        --expect-signer mallory/sender_ed25519_pk.bin --replay-db rx.db --mac-key mac.key \
        --in "$1" --out "$2"
}
# Under the first signer's pin the second signer's packet is refused as
# signed by another key, before the replay check, so its counter stays
# unused: the packet is accepted under its own signer's pin next.
expect_fail "second signer's packet under the first signer's pin names both keys" \
    "^ERR: UnexpectedSigner: the packet is signed by Ed25519 key $(fingerprint mallory/sender_ed25519_pk.bin), not by the pinned key $(fingerprint keys/sender_ed25519_pk.bin)$" \
    dec_replay m1.bin t.txt
dec_as_mallory m1.bin pm1.txt >/dev/null || fail "second signer's first packet must use its own counter"
cmp -s msg.txt pm1.txt || fail "second signer plaintext mismatch"
pass "independent signers keep independent replay counters"
expect_fail "second signer's replay rejected" "replay" dec_as_mallory m1.bin t.txt
expect_fail "first signer's replay still rejected" "replay" dec_replay r3.bin t.txt
expect_fail "packet of one signer rejected under the other's pin" \
    "^ERR: UnexpectedSigner: the packet is signed by Ed25519 key $(fingerprint keys/sender_ed25519_pk.bin), not by the pinned key $(fingerprint mallory/sender_ed25519_pk.bin)$" \
    dec_as_mallory r1.bin t.txt

# Deleting the receiver's DB no longer resets the counters: the replay is
# refused because the DB is gone, not accepted against a fresh, empty one.
rm -f rx.db
expect_fail "replay after deleting the receiver DB is refused" "not found" dec_replay r1.bin t.txt

# ---------------------------------------------------------------- input size limits
# A file larger than its use allows is refused before it is read into memory
# (NKX-AUD-031). The largest plaintext a packet carries is 1 MiB minus the
# 16-byte tag; it still round trips.
head -c 1048560 /dev/zero >max.txt
"$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --in max.txt --out max.bin >/dev/null \
    || fail "the largest plaintext must encrypt"
"$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --in max.bin --out max.out >/dev/null 2>&1 || fail "the largest plaintext must decrypt"
cmp -s max.txt max.out || fail "largest plaintext round trip mismatch"
pass "the largest plaintext (1 MiB - 16 B) round trips"
head -c 1048561 /dev/zero >over.txt
expect_fail "plaintext one byte over the limit is refused" "exceeds the 1048560-byte limit" \
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --in over.txt --out t.bin
head -c $((2 * 1024 * 1024 + 1)) /dev/zero >big.pkt
expect_fail "packet file over 2 MiB is refused" "exceeds the 2097152-byte limit" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk keys/receiver_x25519_sk.bin \
    --allow-unauthenticated --in big.pkt --out t.txt
head -c 8193 /dev/zero >big.key
expect_fail "key file over 8 KiB is refused" "exceeds the 8192-byte limit" \
    "$BIN" decrypt --rx-pk keys/receiver_x25519_pk.bin --rx-sk big.key --allow-unauthenticated \
    --in c1.bin --out t.txt

# ---------------------------------------------------------------- post-quantum path
if [ "$PQC" = "--pqc" ]; then
    "$BIN" gen-receiver pq --kem hybrid >/dev/null
    owner_only pq/receiver_hybrid_sk.bin || fail "hybrid secret key is readable by other users"
    "$BIN" encrypt --rx-pk pq/receiver_hybrid_pk.bin --kem hybrid --in msg.txt --out k1.bin >/dev/null
    "$BIN" decrypt --rx-pk pq/receiver_hybrid_pk.bin --rx-sk pq/receiver_hybrid_sk.bin \
        --allow-unauthenticated --in k1.bin --out pk1.txt >/dev/null 2>&1
    cmp -s msg.txt pk1.txt || fail "hybrid KEM round trip mismatch"
    pass "hybrid X25519+ML-KEM-1024 round trip"

    for off in 2 62; do
        cp k1.bin t.bin
        flip_byte t.bin "$off"
        expect_fail "hybrid packet header byte $off tamper rejected" "AeadAuthFailed" \
            "$BIN" decrypt --rx-pk pq/receiver_hybrid_pk.bin --rx-sk pq/receiver_hybrid_sk.bin \
            --allow-unauthenticated --in t.bin --out t.txt
    done

    # PQC signer: the public key is required and is bound into the packet.
    "$BIN" gen-signer pqs --sig-type mldsa >/dev/null
    "$BIN" gen-signer pqm --sig-type mldsa >/dev/null
    owner_only pqs/sender_mldsa87_sk.bin || fail "ML-DSA secret key is readable by other users"
    chmod 600 pqs/*_sk.bin pqm/*_sk.bin
    "$BIN" encrypt --rx-pk pq/receiver_hybrid_pk.bin --kem hybrid \
        --pqc-sign-key pqs/sender_mldsa87_sk.bin --pqc-sign-pk pqs/sender_mldsa87_pk.bin \
        --pqc-sig-type mldsa --in msg.txt --out ks1.bin >/dev/null
    "$BIN" decrypt --rx-pk pq/receiver_hybrid_pk.bin --rx-sk pq/receiver_hybrid_sk.bin \
        --expect-pqc-signer pqs/sender_mldsa87_pk.bin --pqc-sig-type mldsa \
        --in ks1.bin --out pks1.txt >pks1.out
    cmp -s msg.txt pks1.txt || fail "PQC-signed round trip mismatch"
    [ "$(tail -n 1 pks1.out)" = "sender: ML-DSA-87 (--expect-pqc-signer) key fingerprint $(fingerprint pqs/sender_mldsa87_pk.bin) (pinned, signature verified)" ] \
        || { cat pks1.out >&2; fail "a PQC-pinned decrypt must end with the verified signer's fingerprint"; }
    pass "hybrid KEM + ML-DSA-87 signed round trip"
    # The packet carries only the ML-DSA key id, so without the pinned key
    # the signature cannot be verified: refused, even anonymously.
    expect_fail "a PQC signature without --expect-pqc-signer is refused" "SignatureUnverifiable" \
        "$BIN" decrypt --rx-pk pq/receiver_hybrid_pk.bin --rx-sk pq/receiver_hybrid_sk.bin \
        --allow-unauthenticated --in ks1.bin --out t.txt
    # Under another PQC pin no signer is named: the packet carries only the
    # ML-DSA key id, so another key's signature cannot be told from a
    # forged one. SignatureVerifyFailed, not UnexpectedSigner.
    expect_fail "PQC packet rejected under another PQC signer" "^ERR: SignatureVerifyFailed: " \
        "$BIN" decrypt --rx-pk pq/receiver_hybrid_pk.bin --rx-sk pq/receiver_hybrid_sk.bin \
        --expect-pqc-signer pqm/sender_mldsa87_pk.bin --pqc-sig-type mldsa \
        --in ks1.bin --out t.txt
    expect_fail "PQC signing without --pqc-sign-pk is refused" "pqc-sign-pk" \
        "$BIN" encrypt --rx-pk pq/receiver_hybrid_pk.bin --kem hybrid \
        --pqc-sign-key pqs/sender_mldsa87_sk.bin --pqc-sig-type mldsa --in msg.txt --out t.bin
    expect_fail "PQC signing with a mismatched public key is refused" "SignerBindingMismatch" \
        "$BIN" encrypt --rx-pk pq/receiver_hybrid_pk.bin --kem hybrid \
        --pqc-sign-key pqs/sender_mldsa87_sk.bin --pqc-sign-pk pqm/sender_mldsa87_pk.bin \
        --pqc-sig-type mldsa --in msg.txt --out t.bin

    # A packet signed with an Ed25519 and an ML-DSA-87 key, under another
    # key's --expect-signer. Neither the Ed25519 signature nor the AEAD
    # associated data covers the signature blocks, so its Ed25519 signature
    # verifies whatever happened to the ML-DSA block on the way. It names the
    # Ed25519 key that signed it only when the ML-DSA signature checks out
    # too, under --expect-pqc-signer; damaged, stripped or added on the way,
    # or not verifiable for want of that pin, it is SignatureVerifyFailed.
    "$BIN" encrypt --rx-pk keys/receiver_x25519_pk.bin --sign-hsm-uri "file://$WORK/keys/sender_ed25519_sk.bin" \
        --pqc-sign-key pqs/sender_mldsa87_sk.bin --pqc-sign-pk pqs/sender_mldsa87_pk.bin \
        --pqc-sig-type mldsa --in msg.txt --out d1.bin >/dev/null
    dec_x25519 --expect-signer keys/sender_ed25519_pk.bin --expect-pqc-signer pqs/sender_mldsa87_pk.bin \
        --pqc-sig-type mldsa --in d1.bin --out pd1.txt >/dev/null || fail "dual-signed round trip"
    cmp -s msg.txt pd1.txt || fail "dual-signed round trip mismatch"
    # The ML-DSA block, [1B type][4B LE length][4627B signature], comes
    # right before the 64-byte Ed25519 signature; flag 0x08 announces it.
    mldsa_block='n = 4627; b = len(s) - 64 - 5 - n; assert s[b + 1:b + 5] == n.to_bytes(4, "little")'
    edit_packet d1.bin d1_pqflip.bin "s = d; $mldsa_block; d[b + 5 + 100] ^= 0x01"
    edit_packet d1.bin d1_pqstripped.bin "s = d; $mldsa_block; del d[b:b + 5 + n]; d[1] &= 0xF7"
    edit_packet s1.bin s1_pqadded.bin "s = open('d1.bin', 'rb').read(); $mldsa_block; d[-64:-64] = s[b:b + 5 + n]; d[1] |= 0x08"
    dec_other_pin() {   # dec_other_pin <packet> [<options>...]: under another key's --expect-signer
        local f="$1"; shift
        dec_x25519 --expect-signer mallory/sender_ed25519_pk.bin "$@" --in "$f" --out other.txt
    }
    sig_failed="ERR: SignatureVerifyFailed: signature verification failed"
    rm -f other.txt
    for f in d1.bin d1_pqflip.bin d1_pqstripped.bin s1_pqadded.bin; do
        for pqc_pin in no yes; do
            want="$sig_failed"
            [ "$f/$pqc_pin" != d1.bin/yes ] || want="$other_signer_err"
            set +e
            if [ "$pqc_pin" = yes ]; then
                out="$(dec_other_pin "$f" --expect-pqc-signer pqs/sender_mldsa87_pk.bin --pqc-sig-type mldsa 2>&1)"; rc=$?
            else
                out="$(dec_other_pin "$f" 2>&1)"; rc=$?
            fi
            set -e
            [ "$rc" -eq 2 ] && [ "$out" = "$want" ] \
                || { echo "$out" >&2; fail "$f under another key's --expect-signer (PQC pin: $pqc_pin): exit code $rc, expected: $want"; }
        done
    done
    [ ! -e other.txt ] || fail "a rejected dual-signed packet created --out"
    pass "a dual-signed packet names another signer only when its ML-DSA signature checks out too"
fi

echo "== $PASS checks passed =="
