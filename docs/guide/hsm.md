---
title: HSM integration
description: Drive Nocturne-KX from a real PKCS#11 token, SoftHSM2 for dev/CI, Thales / Utimaco / YubiHSM2 / AWS CloudHSM for production.
---

# HSM integration

Nocturne-KX never touches a private key directly when configured for
HSM mode. The CLI selects an HSM via a URI scheme:

| URI                          | Backend                | Use case             |
|------------------------------|------------------------|----------------------|
| `file:///path/to/sk.bin`     | `FileHSM`              | Dev / fixture-only   |
| `hsm://&lt;token_id&gt;:&lt;key_label&gt;` | `PKCS11HSM` adapter   | Production HSM       |

`FileHSM` accepts both raw 64 B Ed25519 secret keys and the encrypted
`NCHSM2` format (Argon2id-derived AEAD). The CLI takes its passphrase
from `--hsm-pass-file <file>` (`-` reads stdin) and hands it to
`FileHSM` in-process; without that option, `NOCTURNE_HSM_PASSPHRASE` is
used. `--hsm-pass` still works but is deprecated: argv is visible to
other local users.

## SoftHSM2, local dev and CI

The cheapest way to exercise the PKCS#11 code path is SoftHSM2. The
[CI workflow](https://github.com/Bufffer/nocturne-kx/blob/main/.github/workflows/cmake.yml)
runs the same recipe on every push.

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

# 4. Point the CLI at it
export PKCS11_LIB=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
export NOCTURNE_HSM_PIN=1234

./build/nocturne-kx encrypt \
  --rx-pk ./keys/receiver_hybrid_pk.bin \
  --kem hybrid \
  --sign-hsm-uri "hsm://nocturne-dev:my-signing-key" \
  --in plaintext.txt --out msg.pkt
```

Behind the scenes the CLI's inline `PKCS11HSM` is a thin adapter that
forwards every call to `nocturne::hsm::PKCS11HSM`. The full v2.40
`CK_FUNCTION_LIST` layout, 68 function pointer slots in OASIS spec
order, was rewritten in P7.1 (commit `c8f9767`) after the SoftHSM CI
step caught a struct misalignment that had been latent for months.

::: tip CI proves the wiring
The `cmake.yml` workflow's "SoftHSM PKCS#11 integration (must pass)"
step generates a key in SoftHSM, signs with it, then verifies the
signature against the public key the HSM just reported. 13 assertions
across one Catch2 case, green on every push to `main`.
:::

## Production providers

### Thales Luna Network HSM

```bash
export PKCS11_LIB=/usr/safenet/lunaclient/lib/libCryptoki2_64.so
./build/nocturne-kx encrypt --sign-hsm-uri "hsm://prod-token:rsa-key-01" ...
```

The session pool starts at `min_sessions=4`; raise via the
`KeyPolicy` if your throughput needs more parallel signs.

### Utimaco SecurityServer

```bash
export PKCS11_LIB=/opt/utimaco/lib/libcs_pkcs11_R3.so
```

### YubiHSM2 (via yubihsm-shell PKCS#11)

```bash
export PKCS11_LIB=/usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so
export YUBIHSM_PKCS11_CONF=/path/to/yubihsm_pkcs11.conf
```

### AWS CloudHSM

```bash
export PKCS11_LIB=/opt/cloudhsm/lib/libcloudhsm_pkcs11.so
```

## PKCS#11 call flow

What the CLI actually does on the wire when you set `--sign-hsm-uri "hsm://..."`:

1. `C_Initialize`: load the library, start the Cryptoki subsystem.
2. `C_GetSlotList`: enumerate available slots; select the one whose `CK_TOKEN_INFO.label` matches the URI's token ID.
3. `C_OpenSession(CKF_SERIAL_SESSION | CKF_RW_SESSION)`: open a session on that slot.
4. `C_Login(CKU_USER, pin)`: authenticate with `NOCTURNE_HSM_PIN`.
5. `C_FindObjectsInit` + `C_FindObjects` + `C_FindObjectsFinal`: locate the key object by `CKA_LABEL`.
6. `C_SignInit(CKM_EDDSA, key_handle)`: prepare the session for Ed25519 signing.
7. `C_Sign(canonical_bytes, ...)`: sign the packet head; receive 64 B signature.
8. `C_CloseSession`: release the session; `C_Finalize` on shutdown.

The full OASIS v2.40 `CK_FUNCTION_LIST` layout, 68 function pointer slots
in spec order, is what P7.1 (commit `c8f9767`) fixed. The hand-rolled
struct before that had the wrong slot count and wrong offsets, which caused
a SIGSEGV inside SoftHSM2's dispatcher on first call.

## Mechanism support

Nocturne uses **CKM_EDDSA** (PKCS#11 v3.0+) for Ed25519. Verify your
provider exposes it via `pkcs11-tool --list-mechanisms`, the older
**CKM_ECDSA** is not Ed25519-compatible and the CLI refuses to fall
back silently. Key generation uses **CKM_EC_EDWARDS_KEY_PAIR_GEN**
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
