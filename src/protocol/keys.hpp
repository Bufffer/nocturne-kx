/// @file keys.hpp
/// @brief Thin inline wrappers around libsodium's X25519 and Ed25519
///        keypair primitives, and the public-key fingerprint that the CLI
///        and decrypt print.
///
/// libsodium writes the secret key straight into the returned key pair's
/// @ref Secret, which wipes itself on destruction and when moved from.
/// There is no intermediate buffer, so no second copy of the key exists,
/// and the caller has nothing to wipe by hand.
///
/// Extracted from @c nocturne-kx.cpp during P5.7 because both that
/// translation unit and @c src/protocol/messaging.cpp need to call the
/// same generators.

#pragma once

#include "../core/byte_span.hpp"
#include "../core/types.hpp"

#include <array>
#include <cstdint>
#include <string>

#include <sodium.h>

namespace nocturne {

/// @brief Fingerprint of a public key: the lowercase hex BLAKE2b-256 hash
///        of its bytes, as `b2sum -l 256 <pk-file>` prints it for a key
///        file. The CLI prints it in the `sender:` line of a decrypt, and
///        decrypt puts it into the @c ErrorCode::UnexpectedSigner message,
///        so both name a key the same way.
/// @par Exception safety: Only `std::bad_alloc` can propagate.
[[nodiscard]] inline std::string key_fingerprint(BytesView public_key) {
    std::array<std::uint8_t, crypto_generichash_BYTES> hash{};
    // BLAKE2b with a 32-byte output and no key cannot fail.
    (void)crypto_generichash(hash.data(), hash.size(), public_key.data(), public_key.size(),
                             nullptr, 0);
    std::array<char, 2 * crypto_generichash_BYTES + 1> hex{};
    sodium_bin2hex(hex.data(), hex.size(), hash.data(), hash.size());
    return std::string{hex.data(), 2 * crypto_generichash_BYTES};
}

[[nodiscard]] inline X25519KeyPair gen_x25519() {
    check_sodium();
    X25519KeyPair kp;
    crypto_kx_keypair(kp.pk.data(), kp.sk.data());
    return kp;
}

[[nodiscard]] inline Ed25519KeyPair gen_ed25519() {
    check_sodium();
    Ed25519KeyPair kp;
    if (crypto_sign_keypair(kp.pk.data(), kp.sk.data()) != 0) {
        throw CryptoError("ed25519 keypair generation failed");
    }
    return kp;
}

}  // namespace nocturne
