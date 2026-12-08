/**
 * @file sig_interface.cpp
 * @brief Implementation of signature interface utilities (destructors).
 */

#include "sig_interface.hpp"
#include "../../core/secret.hpp"

#include <utility>

namespace nocturne {
namespace pqc {

SigKeyPair::SigKeyPair(SigKeyPair&& other) noexcept
    : public_key(std::move(other.public_key)),
      secret_key(std::move(other.secret_key)),
      type(other.type),
      created_at(other.created_at) {
    secure_clear(other.secret_key);  // No-op: a moved-from vector is empty.
}

SigKeyPair& SigKeyPair::operator=(SigKeyPair&& other) noexcept {
    if (this != &other) {
        secure_clear(secret_key);
        public_key = std::move(other.public_key);
        secret_key = std::move(other.secret_key);
        type       = other.type;
        created_at = other.created_at;
        secure_clear(other.secret_key);
    }
    return *this;
}

SigKeyPair::~SigKeyPair() {
    secure_clear(secret_key);
}

} // namespace pqc
} // namespace nocturne
