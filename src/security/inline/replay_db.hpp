/// @file replay_db.hpp
/// @brief Encrypted, MAC-authenticated on-disk counter store used to
///        detect replayed packets.
///
/// **Threat model.** A packet's counter must monotonically increase
/// for a given (receiver, sender, session) tuple. The ReplayDB persists
/// the highest counter seen so far for each tuple. On every received
/// packet the receiver consults the DB; a counter ≤ the stored value
/// is a replay and is rejected.
///
/// **Storage.** The on-disk file is XChaCha20-Poly1305 encrypted with a
/// key derived from the MAC key (`crypto_generichash(mac_key,
/// "replaydb-enc")`). Each persist cycle increments the file's version
/// counter; rollback by an attacker with file-system access is
/// detected only by the optional external counter, which is a plain
/// file the user supplies (CLI: --tpm-counter). Nothing here talks to a
/// TPM.
///
/// **Counter binding.** A store written while an external counter is
/// configured records that in its encrypted, authenticated content, as
/// the metadata line `#counter-bound:1`. From then on it refuses to open
/// without a counter path, or with the counter file missing, instead of
/// silently dropping rollback detection. Metadata keys start with '#',
/// which no counter key can, and an unknown one is refused rather than
/// ignored. A store without metadata (every store written before
/// binding existed) opens exactly as before.
///
/// **Legacy format.** Older deployments may still hold an unencrypted
/// `[version|json_len|json|MAC]` file. The loader auto-detects via the
/// MSB of the version field; the encrypted format sets that bit.
///
/// @par Thread safety
///   Every public method takes an internal mutex. Safe to share across
///   threads.
/// @par Exception safety
///   In-memory state changes commit only after persist_unlocked
///   succeeds. The on-disk store is replaced via temp-file rename, but
///   without fsync, and a failed rename falls back to remove + rename;
///   a crash or power loss can therefore still leave a missing, empty
///   or older file (NKX-AUD-005).
///
/// @version 1.0.0

#pragma once

#include "../../core/byte_span.hpp"
#include "../../core/types.hpp"
#include "audit_logger.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include <sodium.h>

namespace nocturne {

/// @brief How the ReplayDB constructor treats the on-disk file.
enum class ReplayDbOpen {
    /// The store must already exist. A missing file is refused instead of
    /// silently restarting every counter at zero: deleting the file used to
    /// make every old packet acceptable again (NKX-AUD-004).
    ExistingOnly,
    /// Create a new, empty store and write it to disk immediately. Refused
    /// if the file already exists, or if the external counter shows that a
    /// store existed before (it was deleted). The existence check and the
    /// creation are one atomic step (O_EXCL / CREATE_NEW), so of two
    /// concurrent creators exactly one succeeds. A creation that fails
    /// before the store is complete leaves no file behind.
    CreateNew,
};

/// @brief Encrypted, MAC-protected replay counter store.
///
/// @par Rollback protection and its limit
///   A missing store is an error. Creating one is an explicit act
///   (ReplayDbOpen::CreateNew). Without the MAC key nobody can forge a valid
///   store, so an attacker who can only write to the directory cannot reset
///   the counters. Restoring an *older* copy of a valid store is caught only
///   when an external monotonic counter is configured. That counter's file
///   lives in the same trust domain unless it is backed by a TPM, an HSM or
///   a remote witness.
class ReplayDB {
  public:
    /// @brief Open (default) or explicitly create a ReplayDB at @p p.
    /// @param p                Path to the JSONL-like encrypted file.
    /// @param keyfile          Optional file holding the @c crypto_generichash_KEYBYTES
    ///                         MAC key. If absent or nullopt, a
    ///                         transient (not persisted) key is
    ///                         generated — useful for tests, never for
    ///                         production.
    /// @param tpm_counter_path Optional path to an external monotonic
    ///                         counter file (a plain file). When set,
    ///                         load() refuses to open a file whose
    ///                         version is less than the counter's
    ///                         value, and CreateNew refuses while the
    ///                         counter shows earlier history. The first
    ///                         write with a counter configured binds the
    ///                         store to it for good (see "Counter
    ///                         binding" above).
    /// @param mode             ExistingOnly (default) or CreateNew.
    /// @par Exception safety: Strong. Throws @ref IOError /
    ///                        std::runtime_error on a missing or already
    ///                        existing file (per @p mode), corrupt files,
    ///                        size mismatches, MAC failures, rollback, or a
    ///                        counter-bound store opened without its counter.
    ReplayDB(std::filesystem::path                       p,
             const std::optional<std::filesystem::path>& keyfile          = std::nullopt,
             const std::optional<std::filesystem::path>& tpm_counter_path = std::nullopt,
             ReplayDbOpen                                mode             = ReplayDbOpen::ExistingOnly);

    /// @brief Look up the highest counter for the legacy (rx-only) key.
    [[nodiscard]] std::uint64_t get(const std::string& hexpk);

    /// @brief Record a new high-water counter for the legacy key.
    void set(const std::string& hexpk, std::uint64_t v);

    /// @brief Scoped lookup: composite key of (rx, sender, session).
    [[nodiscard]] std::uint64_t get_scoped(const std::string&                rx_hex,
                                            const std::optional<std::string>& sender_pk_hex,
                                            const std::optional<std::string>& session_id);

    /// @brief Scoped update.
    void set_scoped(const std::string&                rx_hex,
                    const std::optional<std::string>& sender_pk_hex,
                    const std::optional<std::string>& session_id,
                    std::uint64_t                      v);

    /// @brief Atomically raise the scoped counter to @p v.
    ///
    /// Succeeds (returns true and persists) only when @p v is strictly
    /// greater than the stored value; otherwise returns false and leaves
    /// the store untouched. The check and the update happen under one
    /// lock, so two concurrent receivers of the same packet cannot both
    /// accept it. If persisting fails the in-memory value is rolled back
    /// and the exception propagates.
    [[nodiscard]] bool advance_scoped(const std::string&                rx_hex,
                                      const std::optional<std::string>& sender_pk_hex,
                                      const std::optional<std::string>& session_id,
                                      std::uint64_t                      v);

    /// @brief Atomically take the next counter of a scope (sender side).
    ///
    /// Returns the stored value + 1 (1 for a new scope) and persists it
    /// before returning. The read, the increment and the write happen under
    /// one lock, so two threads sharing the store never get the same
    /// value. If persisting fails the in-memory value is rolled back and
    /// the exception propagates. Throws std::overflow_error instead of
    /// wrapping once the scope holds UINT64_MAX.
    [[nodiscard]] std::uint64_t next_scoped(const std::string&                rx_hex,
                                            const std::optional<std::string>& sender_pk_hex,
                                            const std::optional<std::string>& session_id);

    /// @brief Force a flush to disk. Normally automatic on every set*.
    void persist();

    /// @brief Wipe the in-memory MAC and metadata-encryption keys on
    ///        teardown.
    /// @note  Not internally synchronized: destroying an object while
    ///        another thread is still calling into it is undefined
    ///        regardless, so the destructor deliberately skips @c mu_.
    ~ReplayDB();

  private:
    void persist_unlocked();
    void load(ReplayDbOpen mode);
    void create_unlocked();
    /// Serialize and encrypt the store as version @p version.
    [[nodiscard]] Bytes seal_unlocked(std::uint64_t version) const;
    [[nodiscard]] std::optional<std::uint64_t> read_external_counter() const;
    /// @pre tpm_counter_path_ is set.
    void write_external_counter(std::uint64_t value) const;
    /// Create the counter file at version_ if a counter path is set but
    /// the file does not exist yet.
    void ensure_external_counter_unlocked() const;

    static std::string db_temp_path(const std::filesystem::path& p) {
        return p.string() + ".tmp";
    }

    static std::string make_scope_key(const std::string&                rx_hex,
                                      const std::optional<std::string>& sender_pk_hex,
                                      const std::optional<std::string>& session_id) {
        std::string key;
        key.reserve(rx_hex.size()
                    + (sender_pk_hex ? sender_pk_hex->size() : 1)
                    + (session_id    ? session_id->size()    : 1) + 16);
        key += "rx=";   key += rx_hex;
        key += "&snd="; key += (sender_pk_hex ? *sender_pk_hex : std::string{"-"});
        key += "&sid="; key += (session_id    ? *session_id    : std::string{"-"});
        return key;
    }

    std::filesystem::path                                                            path_;
    std::unordered_map<std::string, std::uint64_t>                                    m_;
    std::mutex                                                                        mu_;
    std::array<std::uint8_t, crypto_generichash_KEYBYTES>                             mac_key_{};
    std::array<std::uint8_t, crypto_aead_xchacha20poly1305_ietf_KEYBYTES>             enc_key_{};
    /// Version of the store as last read from or written to disk.
    std::uint64_t                                                                     version_{1};
    std::optional<std::filesystem::path>                                              tpm_counter_path_{};
    /// Written into the store; set when it was loaded bound or a counter
    /// path is configured. Never cleared.
    bool                                                                              counter_bound_{false};
};

}  // namespace nocturne
