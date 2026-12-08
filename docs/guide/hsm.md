---
title: HSM integration
description: Sign Nocturne-KX packets with an Ed25519 key held in a PKCS#11 token. Tested with SoftHSM2 only.
---

# HSM integration

In HSM mode the classical Ed25519 signing key stays on a PKCS#11 token
and signs there. It is the only key an HSM can hold: the receiver's KEM
keys, PQC signing keys, the replay DB MAC key and the audit signing key
are always files that the process reads. The CLI selects the signer
with a URI:

| URI                          | Backend                | Use case             |
|------------------------------|------------------------|----------------------|
| `file:///path/to/sk.bin`     | `FileHSM`              | Development only: the key is a file |
| `hsm://<token_label>:<key_label>` | `PKCS11HSM` adapter   | PKCS#11 token (tested with SoftHSM2 only) |

`FileHSM` accepts both raw 64 B Ed25519 secret keys and the encrypted
`NCHSM2` format (Argon2id-derived AEAD). The CLI takes its passphrase
from `--hsm-pass-file <file>` (`-` reads one line of stdin; on a terminal
it prompts and turns echo off while you type) and hands it to
`FileHSM` in-process; without that option, `NOCTURNE_HSM_PASSPHRASE` is
used. `--hsm-pass` still works but is deprecated: argv is visible to
other local users. Nothing in the toolkit writes `NCHSM2` files.

The passphrase file is read as UTF-8 (a byte order mark is dropped,
UTF-16 is refused). On Windows, `--hsm-pass` and
`NOCTURNE_HSM_PASSPHRASE` arrive in the ANSI code page rather than UTF-8,
so a non-ASCII passphrase is only reliable from a file.

## SoftHSM2, local dev and CI

The cheapest way to exercise the PKCS#11 code path is SoftHSM2. The
[CI workflow](https://github.com/Bufffer/nocturne-kx/blob/main/.github/workflows/cmake.yml)
initialises a token the same way on pushes and pull requests to `main`
and runs the `PKCS11HSM` tests against it.

```bash
# 1. Install
sudo apt-get install -y softhsm2

# 2. Configure a token directory in this project
mkdir -p .softhsm/tokens
export SOFTHSM2_CONF=$(pwd)/.softhsm/softhsm2.conf
echo "directories.tokendir = $(pwd)/.softhsm/tokens" > $SOFTHSM2_CONF

# 3. Initialise a token
softhsm2-util --init-token --slot 0 \
  --label "nocturne-dev" --so-pin 0000 --pin 1234

# 4. Create an Ed25519 key pair (CKM_EC_EDWARDS_KEY_PAIR_GEN) labelled
#    my-signing-key on the token with the token's own tools. The CLI does
#    not generate HSM keys; the tests use nocturne::hsm::PKCS11HSM::generate_key.

# 5. Point the CLI at it
export PKCS11_LIB=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
export NOCTURNE_HSM_PIN=1234

./build/nocturne-kx encrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --kem hybrid \
  --sign-hsm-uri "hsm://nocturne-dev:my-signing-key" \
  --in plaintext.txt --out msg.pkt
```

The key needs a public-key object with the same label: the CLI reads it
and binds it into the packet. A receiver pins that key with
`--expect-signer`, a file holding the raw 32-byte public key. The CLI
cannot export it from the token; read `CKA_EC_POINT` with your token's
tools and keep its last 32 bytes.

Behind the scenes the CLI's inline `PKCS11HSM` is a thin adapter that
forwards every call to `nocturne::hsm::PKCS11HSM`. The full v2.40
`CK_FUNCTION_LIST` layout, 68 function pointer slots in OASIS spec
order, was rewritten in P7.1 (commit `c8f9767`) after the SoftHSM CI
step caught a struct misalignment that had been latent for months.

::: tip What CI covers
The `cmake.yml` workflow's "SoftHSM PKCS#11 integration (must pass)"
step runs two Catch2 test cases against `nocturne::hsm::PKCS11HSM`:
key generation, signing and verification against the public key the
token reports, loading that key from a second instance, rejecting an
unknown token label, concurrent signing through the session pool, and
keeping other instances working when one is destroyed. The CLI's
`hsm://` path is not part of it.
:::

## Other PKCS#11 modules (untested)

`PKCS11HSM` was written for any module that offers `CKM_EDDSA` with
Ed25519 keys, but only SoftHSM2 has been tested. Thales Luna, Utimaco,
YubiHSM2 and AWS CloudHSM have not been tried; whether they work
depends on their Ed25519 support. Their modules usually live at:

```bash
export PKCS11_LIB=/usr/safenet/lunaclient/lib/libCryptoki2_64.so      # Thales Luna
export PKCS11_LIB=/opt/utimaco/lib/libcs_pkcs11_R3.so                  # Utimaco
export PKCS11_LIB=/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so   # YubiHSM2
export PKCS11_LIB=/opt/cloudhsm/lib/libcloudhsm_pkcs11.so              # AWS CloudHSM
```

The key label in the URI must name an Ed25519 key; RSA and NIST-curve
keys do not work. Each `PKCS11HSM` opens a fixed pool of two sessions at
start-up; the size is not configurable.

## PKCS#11 call flow

What the CLI does when you set `--sign-hsm-uri "hsm://..."`:

1. Load the module named by `PKCS11_LIB` and call `C_GetFunctionList`.
2. `C_Initialize` with `CKF_OS_LOCKING_OK`, once per module per process (`CKR_CRYPTOKI_ALREADY_INITIALIZED` is accepted).
3. `C_GetSlotList` + `C_GetTokenInfo`: select the slot whose token label matches the URI's token label. An unknown label is an error.
4. `C_OpenSession(CKF_SERIAL_SESSION | CKF_RW_SESSION)` twice: a fixed pool of two sessions.
5. `C_Login(CKU_USER, pin)` with `NOCTURNE_HSM_PIN`, if it is set. The CLI's copies of the PIN are wiped afterwards; the environment variable itself stays in the process environment.
6. `C_FindObjectsInit` + `C_FindObjects` + `C_FindObjectsFinal`: find the private and the public key object by `CKA_CLASS` and `CKA_LABEL`, and read the public key from `CKA_EC_POINT` (`C_GetAttributeValue`).
7. `C_SignInit(CKM_EDDSA, key_handle)` + `C_Sign` over the packet bytes with the signature fields cleared; a 64 B signature comes back. The CLI then verifies it with libsodium against the public key from step 6.
8. On exit: `C_Logout` (only by the last instance logged in), `C_CloseSession` for each session, and `C_Finalize` when the last user of the module goes and this process initialised it.

The full OASIS v2.40 `CK_FUNCTION_LIST` layout, 68 function pointer slots
in spec order, is what P7.1 (commit `c8f9767`) fixed. The hand-rolled
struct before that had the wrong slot count and wrong offsets, which caused
a SIGSEGV inside SoftHSM2's dispatcher on first call.

## Mechanism support

Nocturne uses **CKM_EDDSA** (PKCS#11 v3.0+) for Ed25519. Verify your
provider exposes it via `pkcs11-tool --list-mechanisms`, the older
**CKM_ECDSA** is not Ed25519-compatible and the CLI does not fall back
to it. Key generation uses **CKM_EC_EDWARDS_KEY_PAIR_GEN**
with `CKA_EC_PARAMS = id-Ed25519` OID DER.

## FIPS mode

Nocturne-KX has no FIPS mode. `nocturne::hsm::PKCS11HSM` takes a
`require_fips` constructor argument (the CLI sets it from
`NOCTURNE_HSM_FIPS=1`), but the flag is only a label: `get_status()`
copies it into `HSMStatus::fips_mode` and nothing else reads it. No slot
and no mechanism is refused. PKCS#11 v2.40 has no standard token flag
that reports FIPS 140 validation or an approved mode, so the adapter
cannot check one. If you need FIPS 140-3, put the token into its FIPS
mode with the vendor's tools. That covers only the Ed25519 signing key:
KEM, AEAD and PQC operations always run in libsodium and liboqs, which
are not FIPS-validated modules.

## Audit trail

`PKCS11HSM` keeps an in-memory `AuditRecord` (timestamp, operation,
key label, result, error, `operator_id = "system"`) for initialise,
finalise, sign, verify, login and logout. `get_audit_trail(start, end)`
returns them; the oldest are dropped once the trail is full. Nothing
writes them to disk, and the CLI does not copy them into its
`--audit-log` file, so they are lost when the process exits. See the
[audit guide](./audit) for what the CLI log does record.
