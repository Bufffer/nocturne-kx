/**
 * @file kem_interface.cpp
 * @brief Implementation of KEM interface utilities
 */

#include "kem_interface.hpp"
#include "../../core/secret.hpp"
#include "../../core/side_channel.hpp"
#include <sodium.h>
#include <utility>

namespace nocturne {
namespace pqc {

KEMKeyPair::KEMKeyPair(KEMKeyPair&& other) noexcept
    : public_key(std::move(other.public_key)),
      secret_key(std::move(other.secret_key)),
      type(other.type),
      created_at(other.created_at),
      hsm_key_id(other.hsm_key_id) {
    secure_clear(other.secret_key);  // No-op: a moved-from vector is empty.
}

KEMKeyPair& KEMKeyPair::operator=(KEMKeyPair&& other) noexcept {
    if (this != &other) {
        secure_clear(secret_key);
        public_key = std::move(other.public_key);
        secret_key = std::move(other.secret_key);
        type       = other.type;
        created_at = other.created_at;
        hsm_key_id = other.hsm_key_id;
        secure_clear(other.secret_key);
    }
    return *this;
}

// KEMKeyPair destructor - securely wipe secret key
KEMKeyPair::~KEMKeyPair() {
    secure_clear(secret_key);
}

KEMSharedSecret::KEMSharedSecret(KEMSharedSecret&& other) noexcept
    : secret(other.secret), type(other.type) {
    sodium_memzero(other.secret.data(), other.secret.size());
}

KEMSharedSecret& KEMSharedSecret::operator=(KEMSharedSecret&& other) noexcept {
    if (this != &other) {
        secret = other.secret;  // Overwrites the old secret in place.
        type   = other.type;
        sodium_memzero(other.secret.data(), other.secret.size());
    }
    return *this;
}

// KEMSharedSecret destructor - securely wipe shared secret
KEMSharedSecret::~KEMSharedSecret() {
    side_channel::secure_zero_memory(
        secret.data(), secret.size());
}

} // namespace pqc
} // namespace nocturne
