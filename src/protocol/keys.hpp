/// @file keys.hpp
/// @brief Thin inline wrappers around libsodium's X25519 and Ed25519
///        keypair primitives.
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

#include "../core/types.hpp"

#include <sodium.h>

namespace nocturne {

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
