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
/// detected by an optional external monotonic counter the user
/// supplies: a plain 8-byte file, replaced by rename on every write. It
/// helps only on storage that such an attacker cannot write. Nothing here
/// talks to a TPM. The store file is at most @ref ReplayDB::kMaxFileBytes
/// long: a larger one is refused before it is read, and a write that would
/// exceed it fails.
///
/// **Counter binding.** A store written while an external counter is
/// configured records that in its encrypted, authenticated content, as
/// the metadata line `#counter-bound:1`. From then on it refuses to open
/// without a counter path. Whenever a counter path is configured, the
/// counter file must exist, bound store or not: only
/// ReplayDbOpen::CreateNew creates one, so a missing file is refused,
/// never silently re-created. The binding protects only copies written
/// after it: a copy written before the store's first write with a
/// counter (every backup from before the counter was introduced) carries
/// no binding and still opens when the counter path is left out. Nor
/// does the binding name its counter: any existing counter file at or
/// below the store's version is accepted, and the next write raises it.
/// Metadata keys start with '#', which no counter key can, and an
/// unknown one is refused rather than ignored. A store without metadata
/// (every store written before binding existed) opens exactly as before.
///
/// **Processes.** The constructor takes an exclusive lock on the sibling
/// file `<db>.lock` (flock() on POSIX, LockFileEx() on Windows) before it
/// reads the store, and holds it until the object is destroyed. A second
/// process, or a second ReplayDB object in the same process, therefore
/// never loads the store while another one may still write it: it waits
/// up to @ref ReplayDB::kLockWait and then fails with "replay db is in use
/// by another process". The lock file is created once, with the
/// permissions a new store gets (the umask applies), and never removed:
/// deleting it while the store is in use would let a second holder in.
/// Anyone who can open it can stall the store, so keep the directory
/// private.
///
/// **Legacy format.** Older deployments may still hold an unencrypted
/// `[version|json_len|json|MAC]` file. The loader auto-detects via the
/// MSB of the version field; the encrypted format sets that bit.
///
/// @par Thread safety
///   Every public method takes an internal mutex. Safe to share across
///   threads. Processes cannot share a store at the same time: the lock
///   file admits one ReplayDB object at a time (see "Processes").
/// @par Exception safety
///   Strong. Every write rewrites the whole store into a new, uniquely
///   named temporary file, flushes it to stable storage and renames it
///   over the store (then syncs the directory on POSIX), so a crash
///   leaves either the previous or the new store intact, never a mix.
///   In-memory state changes commit only after persist_unlocked succeeds.
///
/// @version 1.1.0

#pragma once

#include "../../core/byte_span.hpp"
#include "../../core/side_channel.hpp"
#include "../../core/types.hpp"
#include "audit_logger.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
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
    /// store existed before (it was deleted). The complete store is first
    /// written to a temporary file and flushed, then moved to its name only
    /// if nothing exists there yet (link() on POSIX, MoveFileExW() without
    /// MOVEFILE_REPLACE_EXISTING on Windows). So of two concurrent creators
    /// exactly one succeeds, and neither a failure nor a crash leaves an
    /// empty or partial store behind: at most a stray "<db>.tmp-<hex>". On
    /// a POSIX file system without hard links (FAT, exFAT, some network
    /// shares) that move falls back to a check and a rename, which only the
    /// lock file keeps exclusive, among ReplayDB users.
    CreateNew,
};

/// @brief Encrypted, MAC-protected replay counter store.
///
/// @par Rollback protection and its limit
///   A missing store is an error. Creating one is an explicit act
///   (ReplayDbOpen::CreateNew). Without the MAC key nobody can forge a valid
///   store, but an attacker who can write to the directory can put any
///   store sealed under the same key in its place and so reset the
///   counters: a store is bound only to its key (the encryption key is
///   derived from the MAC key alone, and the AEAD associated data is the
///   version). Give every store its own MAC key until the format binds a
///   store to its identity (planned, P2.2-01). Restoring an *older* copy of
///   this store is caught only when an external monotonic counter is
///   configured, and only if that
///   attacker cannot also write the counter file: it is 8 unauthenticated
///   bytes, so whoever can delete it can also rewrite it. Keep it on
///   storage outside their reach (another volume, a remote witness);
///   nothing here talks to a TPM or an HSM.
///
/// @par Scope keys
///   The store keeps one "key:counter" line per scope. A key part (receiver,
///   sender or session) that contains CR, LF or NUL is refused with
///   std::invalid_argument before anything changes: it could inject lines,
///   metadata among them. Hex-encode free-form identifiers, as
///   encrypt_packet/decrypt_packet do.
class ReplayDB {
  public:
    /// Largest store file, in bytes, that the loader reads and a write may
    /// produce: 64 MiB, roughly 350,000 scopes. A larger file is refused
    /// before it is read.
    static constexpr std::size_t kMaxFileBytes = std::size_t{64} * 1024 * 1024;

    /// How long the constructor waits for another holder of the store's
    /// lock file before it gives up (see "Processes" above).
    static constexpr std::chrono::seconds kLockWait{5};

    /// @brief Open (default) or explicitly create a ReplayDB at @p p.
    /// @param p                Path to the JSONL-like encrypted file.
    /// @param keyfile          Optional file holding exactly
    ///                         @c crypto_generichash_KEYBYTES bytes of MAC
    ///                         key. It is read straight into the key's own
    ///                         storage, through no buffer, and never past
    ///                         that size. If nullopt, a transient (not
    ///                         persisted) key is generated — useful for
    ///                         tests, never for production.
    /// @param tpm_counter_path Optional path to an external monotonic
    ///                         counter file. When set, the file must
    ///                         exist (CreateNew creates it, nothing else
    ///                         does), load() refuses to open a store whose
    ///                         version is less than the counter's value,
    ///                         and CreateNew refuses while the counter
    ///                         shows earlier history. The first write
    ///                         with a counter configured binds the store
    ///                         to it for good (see "Counter binding"
    ///                         above).
    /// @param mode             ExistingOnly (default) or CreateNew.
    /// @par Exception safety: Strong. Throws @ref IOError /
    ///                        std::runtime_error on a missing or already
    ///                        existing file (per @p mode), corrupt files,
    ///                        size mismatches, MAC failures, rollback, a
    ///                        missing counter file, a counter-bound store
    ///                        opened without its counter, or a store that
    ///                        another holder keeps locked (see "Processes"
    ///                        above). The keys are wiped on every path.
    ReplayDB(std::filesystem::path                       p,
             const std::optional<std::filesystem::path>& keyfile          = std::nullopt,
             const std::optional<std::filesystem::path>& tpm_counter_path = std::nullopt,
             ReplayDbOpen                                mode             = ReplayDbOpen::ExistingOnly);

    /// @brief The lock file that guards the store at @p db: `<db>.lock`.
    [[nodiscard]] static std::filesystem::path lock_file_path(const std::filesystem::path& db);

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

    /// @brief Release the store's lock. The MAC and metadata-encryption
    ///        keys wipe themselves (see SecretBytes).
    /// @note  Not internally synchronized: destroying an object while
    ///        another thread is still calling into it is undefined
    ///        regardless, so the destructor deliberately skips @c mu_.
    ~ReplayDB();

  private:
    /// @p N secret bytes that wipe themselves when destroyed, and so also
    /// while a throwing constructor unwinds, when ~ReplayDB never runs.
    /// Never copied or moved.
    template <std::size_t N>
    class SecretBytes {
      public:
        SecretBytes() noexcept = default;
        ~SecretBytes() { side_channel::secure_zero_memory(bytes_.data(), bytes_.size()); }
        SecretBytes(const SecretBytes&)            = delete;
        SecretBytes& operator=(const SecretBytes&) = delete;

        [[nodiscard]] std::uint8_t*                data() noexcept { return bytes_.data(); }
        [[nodiscard]] const std::uint8_t*          data() const noexcept { return bytes_.data(); }
        [[nodiscard]] static constexpr std::size_t size() noexcept { return N; }

      private:
        std::array<std::uint8_t, N> bytes_{};
    };

    /// Exclusive inter-process lock on lock_file_path(path_), held from
    /// construction to destruction. Defined in replay_db.cpp.
    class ProcessLock;

    void persist_unlocked();
    void load(ReplayDbOpen mode);
    void create_unlocked();
    /// Serialize and encrypt the store as version @p version.
    [[nodiscard]] Bytes seal_unlocked(std::uint64_t version) const;
    [[nodiscard]] std::optional<std::uint64_t> read_external_counter() const;
    /// Replace the counter file with @p value. Refuses to lower the value
    /// already stored there.
    /// @pre tpm_counter_path_ is set.
    void write_external_counter(std::uint64_t value) const;
    /// Throw the error for a configured counter whose file is missing.
    /// @pre tpm_counter_path_ is set.
    [[noreturn]] void refuse_missing_counter(std::string_view refused) const;

    /// "rx=<rx>&snd=<sender or ->&sid=<session or ->".
    /// @throws std::invalid_argument if a part contains CR, LF or NUL.
    [[nodiscard]] static std::string make_scope_key(const std::string&                rx_hex,
                                                    const std::optional<std::string>& sender_pk_hex,
                                                    const std::optional<std::string>& session_id);

    std::filesystem::path                                                            path_;
    std::unordered_map<std::string, std::uint64_t>                                    m_;
    std::mutex                                                                        mu_;
    SecretBytes<crypto_generichash_KEYBYTES>                                          mac_key_;
    SecretBytes<crypto_aead_xchacha20poly1305_ietf_KEYBYTES>                          enc_key_;
    /// Version of the store as last read from or written to disk.
    std::uint64_t                                                                     version_{1};
    std::optional<std::filesystem::path>                                              tpm_counter_path_{};
    /// Written into the store; set when it was loaded bound or a counter
    /// path is configured. Never cleared.
    bool                                                                              counter_bound_{false};
    /// Taken by the constructor before the store is read.
    std::unique_ptr<ProcessLock>                                                      lock_;
};

}  // namespace nocturne
