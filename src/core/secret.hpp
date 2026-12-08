/// @file secret.hpp
/// @brief Move-only buffers for secret key material: @ref Secret (fixed
///        size, inline storage) and @ref SecretBytes (variable size, heap).
///
/// Both types follow the same rules (NKX-AUD-030):
///   - No implicit copy. The copy operations are deleted and there is no
///     implicit conversion to the underlying container, so a container, a
///     by-value parameter, `auto x = y` or a plain `std::array` /
///     `std::vector` destination cannot duplicate a key without the author
///     noticing. `clone()` is the deliberate copy.
///   - Moves never throw. std::vector therefore moves them when it
///     reallocates; with a throwing move, std::move_if_noexcept makes it
///     copy instead.
///   - A move leaves the source wiped: a Secret reads as all zero bytes, a
///     SecretBytes is empty. A move-assignment wipes the destination's old
///     secret before it takes the new one.
///   - The destructor wipes with sodium_memzero.
///   - Equality is constant time (sodium_memcmp).
///
/// bytes() hands out a Secret as `const std::array<std::uint8_t, N>&` and a
/// SecretBytes as `const std::vector<std::uint8_t>&`, so the primitives that
/// take those types read a secret in place, with no copy. The accessor is
/// named rather than an implicit conversion (NKX-AUD-030-R3): every
/// exposure is written out and can be found with grep, and a typed copy
/// such as `std::array<std::uint8_t, 32> k = kp.sk;` does not compile. A
/// copy made from bytes() is still a plain, never-wiped copy, so keep
/// secrets in these types. bytes() is deleted on temporaries, whose storage
/// dies at the end of the full-expression. Both types are also contiguous
/// byte ranges (begin/end/data/size), so they convert to @c BytesView, a
/// non-owning view.
///
/// Only libsodium and the standard library are used, so the header-only
/// modules (handshake, double ratchet) can hold secrets without linking
/// anything else.
///
/// @par Thread safety
///   Like std::array / std::vector: concurrent reads are safe; a write
///   (including wipe, move and destruction) needs exclusive access.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <utility>
#include <vector>

#include <sodium.h>

namespace nocturne {

/// @brief Zero the bytes of @p bytes, then empty it.
///
/// For the types that must keep a plain std::vector for a secret (their
/// back-ends build or take it as one): std::vector never clears a buffer it
/// frees, so wipe before a move-assignment replaces it and on destruction.
inline void secure_clear(std::vector<std::uint8_t>& bytes) noexcept {
    if (!bytes.empty()) {
        sodium_memzero(bytes.data(), bytes.size());
    }
    bytes.clear();
}

/// @brief Fixed-size secret, stored inline.
/// @tparam N Size in bytes; never changes.
template <std::size_t N>
class Secret {
    static_assert(N > 0, "a Secret must hold at least one byte");

  public:
    using value_type     = std::uint8_t;
    using array_type     = std::array<std::uint8_t, N>;
    using iterator       = std::uint8_t*;
    using const_iterator = const std::uint8_t*;

    /// All bytes zero.
    Secret() noexcept = default;

    /// Copies @p bytes in. Wiping the source remains the caller's job.
    explicit Secret(const array_type& bytes) noexcept : bytes_(bytes) {}

    Secret(const Secret&)            = delete;
    Secret& operator=(const Secret&) = delete;

    Secret(Secret&& other) noexcept : bytes_(other.bytes_) { other.wipe(); }

    /// The old bytes are overwritten in place, so no stale copy remains.
    Secret& operator=(Secret&& other) noexcept {
        if (this != &other) {
            bytes_ = other.bytes_;
            other.wipe();
        }
        return *this;
    }

    ~Secret() { wipe(); }

    /// @brief The deliberate copy.
    [[nodiscard]] Secret clone() const noexcept { return Secret{bytes_}; }

    /// @brief Set every byte to zero. The size does not change.
    void wipe() noexcept { sodium_memzero(bytes_.data(), bytes_.size()); }

    [[nodiscard]] std::uint8_t*       data() noexcept { return bytes_.data(); }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return bytes_.data(); }
    [[nodiscard]] static constexpr std::size_t size() noexcept { return N; }

    [[nodiscard]] iterator       begin() noexcept { return bytes_.data(); }
    [[nodiscard]] iterator       end() noexcept { return bytes_.data() + N; }
    [[nodiscard]] const_iterator begin() const noexcept { return bytes_.data(); }
    [[nodiscard]] const_iterator end() const noexcept { return bytes_.data() + N; }

    /// @brief The bytes as the array type the primitives take: a reference,
    ///        never a copy (see the file comment).
    [[nodiscard]] const array_type& bytes() const& noexcept { return bytes_; }
    const array_type&               bytes() const&& = delete;

    /// @brief Constant-time comparison.
    [[nodiscard]] friend bool operator==(const Secret& a, const Secret& b) noexcept {
        return sodium_memcmp(a.bytes_.data(), b.bytes_.data(), N) == 0;
    }

  private:
    array_type bytes_{};
};

/// @brief Variable-size secret, stored on the heap.
///
/// Wraps a std::vector so that bytes() can hand it to the APIs that take
/// `const std::vector<std::uint8_t>&` (the PQC signature and KEM
/// back-ends) without a copy. It never grows: there is no resize or
/// insert, so the buffer is never reallocated behind a stale copy.
class SecretBytes {
  public:
    /// Empty.
    SecretBytes() noexcept = default;

    /// @p n zero bytes, to be filled through data().
    explicit SecretBytes(std::size_t n) : bytes_(n) {}

    /// @brief Takes over @p bytes; the buffer is adopted, not copied.
    ///
    /// Implicit, so a freshly read buffer can initialise a SecretBytes
    /// member directly (`Config{type, read_all(path)}`). An lvalue vector
    /// does not convert: copying it must be spelled out.
    SecretBytes(std::vector<std::uint8_t>&& bytes) noexcept : bytes_(std::move(bytes)) {}

    SecretBytes(const SecretBytes&)            = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;

    SecretBytes(SecretBytes&& other) noexcept : bytes_(std::move(other.bytes_)) {
        other.wipe();  // No-op: a moved-from vector is empty. Keeps the contract explicit.
    }

    SecretBytes& operator=(SecretBytes&& other) noexcept {
        if (this != &other) {
            wipe();  // std::vector frees the old buffer without clearing it.
            bytes_ = std::move(other.bytes_);
            other.wipe();
        }
        return *this;
    }

    ~SecretBytes() { wipe(); }

    /// @brief The deliberate copy.
    /// @throws std::bad_alloc
    [[nodiscard]] SecretBytes clone() const { return SecretBytes{std::vector<std::uint8_t>(bytes_)}; }

    /// @brief Zero the bytes, then empty the buffer (afterwards empty()).
    void wipe() noexcept { secure_clear(bytes_); }

    [[nodiscard]] std::uint8_t*       data() noexcept { return bytes_.data(); }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return bytes_.data(); }
    [[nodiscard]] std::size_t         size() const noexcept { return bytes_.size(); }
    [[nodiscard]] bool                empty() const noexcept { return bytes_.empty(); }

    [[nodiscard]] std::uint8_t*       begin() noexcept { return bytes_.data(); }
    [[nodiscard]] std::uint8_t*       end() noexcept { return bytes_.data() + bytes_.size(); }
    [[nodiscard]] const std::uint8_t* begin() const noexcept { return bytes_.data(); }
    [[nodiscard]] const std::uint8_t* end() const noexcept { return bytes_.data() + bytes_.size(); }

    /// @brief The bytes as the vector type the back-ends take: a reference,
    ///        never a copy (see the file comment).
    [[nodiscard]] const std::vector<std::uint8_t>& bytes() const& noexcept { return bytes_; }
    const std::vector<std::uint8_t>&               bytes() const&& = delete;

    /// @brief Constant time in the contents; the lengths are not secret.
    [[nodiscard]] friend bool operator==(const SecretBytes& a, const SecretBytes& b) noexcept {
        return a.size() == b.size() &&
               (a.empty() || sodium_memcmp(a.data(), b.data(), a.size()) == 0);
    }

  private:
    std::vector<std::uint8_t> bytes_;
};

static_assert(!std::is_copy_constructible_v<Secret<32>>);
static_assert(!std::is_copy_assignable_v<Secret<32>>);
static_assert(std::is_nothrow_move_constructible_v<Secret<32>>);
static_assert(std::is_nothrow_move_assignable_v<Secret<32>>);
static_assert(!std::is_copy_constructible_v<SecretBytes>);
static_assert(!std::is_copy_assignable_v<SecretBytes>);
static_assert(std::is_nothrow_move_constructible_v<SecretBytes>);
static_assert(std::is_nothrow_move_assignable_v<SecretBytes>);

}  // namespace nocturne
