/// @file secure_storage.hpp
/// @brief Passphrase-protected at-rest secret-key envelope used by the
///        inline @c FileHSM.
///
/// **On-disk format.**
/// @code
///   [6B "NCHSM2" magic]
///   [16B salt]
///   [24B XChaCha20-Poly1305 nonce]
///   [N bytes ciphertext]     // = sk(64) + Poly1305 tag(16) = 80 B
/// @endcode
///
/// The key for AEAD decryption is derived from the passphrase via Argon2id
/// (libsodium's `crypto_pwhash` with INTERACTIVE limits) + the on-disk
/// salt. The 80-byte ciphertext envelopes a 64-byte Ed25519 secret key,
/// the canonical libsodium form (seed+pk concatenated).
///
/// **When to use.** When the operator stores a long-lived signer SK on
/// a filesystem that's not encrypted at rest. The caller passes the
/// passphrase in-process (the CLI reads it from `--hsm-pass-file`); when it
/// passes none, the `NOCTURNE_HSM_PASSPHRASE` environment variable is used.
/// Nothing here writes the passphrase to the environment.
///
/// @par Thread safety
///   Pure function, no shared state. Concurrent calls with disjoint
///   inputs are safe.
/// @par Exception safety
///   Throws std::runtime_error with a concrete diagnostic on format /
///   size / decryption failure. The key derived from the passphrase is
///   wiped on every path, and the output buffer then holds no key.

#pragma once

#include "../../security/inline/memory_protection.hpp"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

#include <sodium.h>

#include "../../core/secret.hpp"

namespace filehsm_secure_storage {

inline constexpr const char* MAGIC     = "NCHSM2";
inline constexpr std::size_t MAGIC_LEN = 6;
inline constexpr std::size_t SALT_LEN  = 16;
static_assert(SALT_LEN == crypto_pwhash_SALTBYTES);

/// @brief Recognize the magic header.
[[nodiscard]] inline bool looks_encrypted(std::span<const std::uint8_t> blob) noexcept {
    return blob.size() > MAGIC_LEN
        && std::memcmp(blob.data(), MAGIC, MAGIC_LEN) == 0;
}

/// @brief Decrypt a passphrase-protected Ed25519 SK blob straight into
///        @p sk_out, so that no other copy of the key is made
///        (NKX-AUD-017(d), Review CLI-1 / XC-2).
///
/// @param blob       The key file's bytes.
/// @param sk_out     Where the 64-byte SK goes, typically guarded memory.
/// @param passphrase The passphrase, read only during the call. When it is
///                   absent, the `NOCTURNE_HSM_PASSPHRASE` environment
///                   variable is used instead.
/// @return     false if @p blob is unrecognized (not passphrase-encrypted;
///             @p sk_out is then untouched); true once @p sk_out holds the
///             key.
/// @par Pre  If passphrase encryption is in use, a non-empty passphrase
///           comes from @p passphrase or from the environment variable.
/// @par Exception safety: Throws std::runtime_error; @p sk_out then holds
///                        no key material.
[[nodiscard]] inline bool
decrypt_sk_with_passphrase(std::span<const std::uint8_t>                       blob,
                           std::span<std::uint8_t, crypto_sign_SECRETKEYBYTES> sk_out,
                           std::optional<std::string_view>                     passphrase = std::nullopt)
{
    if (!looks_encrypted(blob)) return false;

    constexpr std::size_t kNonceLen = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    const auto            body      = blob.subspan(MAGIC_LEN);
    if (body.size() < SALT_LEN + kNonceLen + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw std::runtime_error{"FileHSM: encrypted blob truncated"};
    }
    const auto salt = body.first(SALT_LEN);
    const auto npub = body.subspan(SALT_LEN, kNonceLen);
    const auto ct   = body.subspan(SALT_LEN + kNonceLen);

    // An explicit passphrase wins; the environment variable is only the
    // fallback for operators who set it themselves.
    std::string_view pass;
    if (passphrase) {
        pass = *passphrase;
    } else if (const char* env = std::getenv("NOCTURNE_HSM_PASSPHRASE")) {
        pass = env;
    }
    if (pass.empty()) {
        throw std::runtime_error{
            "FileHSM: no passphrase for the encrypted key "
            "(use --hsm-pass-file or set NOCTURNE_HSM_PASSPHRASE)"};
    }

    // Checked before the costly derivation, which a malformed file never needs.
    if (ct.size() != crypto_sign_SECRETKEYBYTES
                     + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        throw std::runtime_error{"FileHSM: encrypted payload size invalid"};
    }

    // The derived key opens the file without the passphrase: it lives in
    // guarded memory, which is wiped on every path out of this function.
    memory_protection::SecureMemory<std::uint8_t> key{crypto_aead_xchacha20poly1305_ietf_KEYBYTES};
    if (crypto_pwhash(key.get(), key.size(),
                      pass.data(), pass.size(),
                      salt.data(),
                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                      crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_DEFAULT) != 0) {
        throw std::runtime_error{"FileHSM: key derivation failed"};
    }

    unsigned long long pt_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            sk_out.data(), &pt_len, nullptr,
            ct.data(), ct.size(),
            nullptr, 0,
            npub.data(), key.get()) != 0) {
        sodium_memzero(sk_out.data(), sk_out.size());
        throw std::runtime_error{"FileHSM: decryption failed"};
    }
    if (pt_len != crypto_sign_SECRETKEYBYTES) {
        sodium_memzero(sk_out.data(), sk_out.size());
        throw std::runtime_error{"FileHSM: decrypted length mismatch"};
    }
    return true;
}

}  // namespace filehsm_secure_storage
