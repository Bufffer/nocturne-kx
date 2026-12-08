#pragma once

#include "hsm_interface.hpp"
#include "hsm_errors.hpp"
#include "../core/side_channel.hpp"
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <sodium.h>

// PKCS#11 v2.40 headers
#ifdef _WIN32
    #include <windows.h>
    #define PKCS11_LIBRARY_EXTENSION ".dll"
#else
    #include <dlfcn.h>
    #define PKCS11_LIBRARY_EXTENSION ".so"
#endif

// Forward declarations for PKCS#11 types
typedef unsigned long CK_ULONG;
typedef unsigned char CK_BYTE;
typedef CK_BYTE CK_BBOOL;
typedef CK_ULONG CK_RV;
typedef CK_ULONG CK_SESSION_HANDLE;
typedef CK_ULONG CK_OBJECT_HANDLE;
typedef CK_ULONG CK_SLOT_ID;
typedef CK_ULONG CK_FLAGS;
typedef CK_ULONG CK_MECHANISM_TYPE;
typedef void* CK_VOID_PTR;

// PKCS#11 boolean constants
#ifndef CK_TRUE
#define CK_TRUE  ((CK_BBOOL)1)
#endif
#ifndef CK_FALSE
#define CK_FALSE ((CK_BBOOL)0)
#endif

// PKCS#11 return values
#define CKR_OK 0x00000000UL
#define CKR_CANCEL 0x00000001UL
#define CKR_HOST_MEMORY 0x00000002UL
#define CKR_SLOT_ID_INVALID 0x00000003UL
#define CKR_GENERAL_ERROR 0x00000005UL
#define CKR_FUNCTION_FAILED 0x00000006UL
#define CKR_ARGUMENTS_BAD 0x00000007UL
#define CKR_PIN_INCORRECT 0x000000A0UL
#define CKR_PIN_LOCKED 0x000000A4UL
#define CKR_SESSION_HANDLE_INVALID 0x000000B3UL
#define CKR_USER_ALREADY_LOGGED_IN 0x00000100UL
#define CKR_USER_NOT_LOGGED_IN 0x00000101UL
#define CKR_CRYPTOKI_ALREADY_INITIALIZED 0x00000191UL

// PKCS#11 object/key types
#define CKO_PRIVATE_KEY 0x00000003UL
#define CKO_PUBLIC_KEY 0x00000002UL
#define CKK_EC 0x00000003UL
#define CKK_EC_EDWARDS 0x00000040UL
#define CKA_CLASS 0x00000000UL
#define CKA_KEY_TYPE 0x00000100UL
#define CKA_TOKEN 0x00000001UL
#define CKA_LABEL 0x00000003UL
#define CKA_ID 0x00000102UL
#define CKA_EC_PARAMS 0x00000180UL
#define CKA_VALUE 0x00000011UL
#define CKA_SIGN 0x00000108UL
#define CKA_VERIFY 0x0000010AUL

// PKCS#11 mechanisms
#define CKM_ECDSA 0x00001041UL
#define CKM_ECDSA_SHA256 0x00001042UL
// EdDSA (Ed25519/Ed448) — PKCS#11 v3.0+
#define CKM_EDDSA 0x00001057UL
// Edwards-curve key-pair generation (PKCS#11 v3.0+).
#define CKM_EC_EDWARDS_KEY_PAIR_GEN 0x00001055UL
// CKA_EC_POINT contains the encoded curve point (DER OctetString wrapping
// the raw 32-byte Ed25519 public key).
#ifndef CKA_EC_POINT
#define CKA_EC_POINT 0x00000181UL
#endif
// CKA_PRIVATE marks the SK as a token-resident, private object.
#ifndef CKA_PRIVATE
#define CKA_PRIVATE 0x00000002UL
#endif
#ifndef CKA_SENSITIVE
#define CKA_SENSITIVE 0x00000103UL
#endif
#ifndef CKA_EXTRACTABLE
#define CKA_EXTRACTABLE 0x00000162UL
#endif

// PKCS#11 flags
#define CKF_RW_SESSION 0x00000002UL
#define CKF_SERIAL_SESSION 0x00000004UL
// C_Initialize: the library may use the OS's own locking primitives, which
// is required for the concurrent session pool below.
#define CKF_OS_LOCKING_OK 0x00000002UL

// PKCS#11 user types
#define CKU_USER 1UL
#define CKU_SO 0UL

// Cryptoki structures are byte-packed on Windows (OASIS pkcs11.h does
// `#pragma pack(push, cryptoki, 1)` there) and naturally aligned elsewhere.
// A provider DLL is compiled that way, so with natural alignment every
// function pointer after the 2-byte CK_VERSION was read 6 bytes off, and the
// first call into the module jumped to garbage (NKX-AUD-021).
#if defined(_WIN32)
#pragma pack(push, cryptoki, 1)
#endif

// PKCS#11 attribute structure
struct CK_ATTRIBUTE {
    CK_ULONG type;
    CK_VOID_PTR pValue;
    CK_ULONG ulValueLen;
};

// PKCS#11 mechanism structure
struct CK_MECHANISM {
    CK_MECHANISM_TYPE mechanism;
    CK_VOID_PTR pParameter;
    CK_ULONG ulParameterLen;
};

// PKCS#11 v2.40 version struct — sits at the head of CK_FUNCTION_LIST.
// SoftHSM2 and every other compliant provider write {major=2, minor=40}
// here. Two bytes; the next field follows at offset 2 on Windows (packed)
// and at the next pointer boundary elsewhere.
struct CK_VERSION {
    CK_BYTE major;
    CK_BYTE minor;
};

// Token description returned by C_GetTokenInfo. The text fields are
// blank-padded, not NUL-terminated.
struct CK_TOKEN_INFO {
    CK_BYTE    label[32];
    CK_BYTE    manufacturerID[32];
    CK_BYTE    model[16];
    CK_BYTE    serialNumber[16];
    CK_FLAGS   flags;
    CK_ULONG   ulMaxSessionCount;
    CK_ULONG   ulSessionCount;
    CK_ULONG   ulMaxRwSessionCount;
    CK_ULONG   ulRwSessionCount;
    CK_ULONG   ulMaxPinLen;
    CK_ULONG   ulMinPinLen;
    CK_ULONG   ulTotalPublicMemory;
    CK_ULONG   ulFreePublicMemory;
    CK_ULONG   ulTotalPrivateMemory;
    CK_ULONG   ulFreePrivateMemory;
    CK_VERSION hardwareVersion;
    CK_VERSION firmwareVersion;
    CK_BYTE    utcTime[16];
};

// Argument to C_Initialize. Null mutex callbacks plus CKF_OS_LOCKING_OK let
// the module serialise concurrent calls itself. Passing NULL instead (as
// before) declares single-threaded use, which contradicts the session pool.
struct CK_C_INITIALIZE_ARGS {
    CK_RV (*CreateMutex)(CK_VOID_PTR*);
    CK_RV (*DestroyMutex)(CK_VOID_PTR);
    CK_RV (*LockMutex)(CK_VOID_PTR);
    CK_RV (*UnlockMutex)(CK_VOID_PTR);
    CK_FLAGS    flags;
    CK_VOID_PTR pReserved;
};

// Full PKCS#11 v2.40 CK_FUNCTION_LIST layout (OASIS spec §A.6).
//
// The provider (SoftHSM2, Thales Luna, Utimaco, AWS CloudHSM, YubiHSM2,
// …) hands us a pointer to its function list via C_GetFunctionList.
// THE STRUCT LAYOUT MUST MATCH THE SPEC EXACTLY: 1 version prefix + 68
// function pointers in this order. A short or reordered struct lets
// `functions_->C_Sign` resolve to a completely different slot — silent
// memory corruption at best, SIGSEGV the moment the dispatched function
// touches an argument.
//
// We only declare typed signatures for the 17 functions this codebase
// actually calls; the remaining 51 are reserved as `void*` slots so the
// layout stays correct without forcing us to maintain typedefs we don't
// use. Adding a new call site means promoting the matching slot from
// `void*` to its typed signature in place — never reordering.
struct CK_FUNCTION_LIST {
    CK_VERSION version;

    CK_RV (*C_Initialize)(CK_VOID_PTR);
    CK_RV (*C_Finalize)(CK_VOID_PTR);
    void*  C_GetInfo;
    void*  C_GetFunctionList;
    CK_RV (*C_GetSlotList)(CK_BBOOL, CK_SLOT_ID*, CK_ULONG*);
    void*  C_GetSlotInfo;
    CK_RV (*C_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO*);
    void*  C_GetMechanismList;
    void*  C_GetMechanismInfo;
    void*  C_InitToken;
    void*  C_InitPIN;
    void*  C_SetPIN;
    CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR, CK_VOID_PTR, CK_SESSION_HANDLE*);
    CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
    void*  C_CloseAllSessions;
    void*  C_GetSessionInfo;
    void*  C_GetOperationState;
    void*  C_SetOperationState;
    CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE);
    void*  C_CreateObject;
    void*  C_CopyObject;
    void*  C_DestroyObject;
    void*  C_GetObjectSize;
    CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
    void*  C_SetAttributeValue;
    CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
    CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
    CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
    void*  C_EncryptInit;
    void*  C_Encrypt;
    void*  C_EncryptUpdate;
    void*  C_EncryptFinal;
    void*  C_DecryptInit;
    void*  C_Decrypt;
    void*  C_DecryptUpdate;
    void*  C_DecryptFinal;
    void*  C_DigestInit;
    void*  C_Digest;
    void*  C_DigestUpdate;
    void*  C_DigestKey;
    void*  C_DigestFinal;
    CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
    CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
    void*  C_SignUpdate;
    void*  C_SignFinal;
    void*  C_SignRecoverInit;
    void*  C_SignRecover;
    CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
    CK_RV (*C_Verify)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG);
    void*  C_VerifyUpdate;
    void*  C_VerifyFinal;
    void*  C_VerifyRecoverInit;
    void*  C_VerifyRecover;
    void*  C_DigestEncryptUpdate;
    void*  C_DecryptDigestUpdate;
    void*  C_SignEncryptUpdate;
    void*  C_DecryptVerifyUpdate;
    void*  C_GenerateKey;
    CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                               CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);
    void*  C_WrapKey;
    void*  C_UnwrapKey;
    void*  C_DeriveKey;
    void*  C_SeedRandom;
    CK_RV (*C_GenerateRandom)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
    void*  C_GetFunctionStatus;
    void*  C_CancelFunction;
    void*  C_WaitForSlotEvent;
};

#if defined(_WIN32)
#pragma pack(pop, cryptoki)
// Packed layout, as the module's pkcs11.h sees it.
static_assert(offsetof(CK_FUNCTION_LIST, C_Initialize) == sizeof(CK_VERSION),
              "CK_FUNCTION_LIST must be byte-packed on Windows");
static_assert(sizeof(CK_ATTRIBUTE) == 2 * sizeof(CK_ULONG) + sizeof(CK_VOID_PTR),
              "CK_ATTRIBUTE must be byte-packed on Windows");
#else
static_assert(offsetof(CK_FUNCTION_LIST, C_Initialize) == alignof(void*),
              "CK_FUNCTION_LIST must be naturally aligned outside Windows");
#endif
static_assert(sizeof(CK_TOKEN_INFO::label) == 32, "CK_TOKEN_INFO label is 32 bytes");

typedef CK_RV (*CK_C_GetFunctionList)(CK_FUNCTION_LIST**);

namespace nocturne {
namespace hsm {

/**
 * @brief PKCS#11 v2.40 HSM implementation (Ed25519 via CKM_EDDSA)
 *
 * Written for any PKCS#11 module that offers CKM_EDDSA (Thales Luna,
 * Utimaco, AWS CloudHSM, YubiHSM2, ...). Only SoftHSM2 is tested (CI).
 *
 * Features:
 * - No FIPS enforcement: require_fips is a label (see the constructor)
 * - A fixed pool of sessions opened at start-up; no session recovery
 * - In-memory audit trail (get_audit_trail); nothing is written to disk
 * - Thread-safe operations
 * - PIN copies wiped after C_Login
 */
class PKCS11HSM : public HSMInterface {
private:
    // Library handle
#ifdef _WIN32
    HMODULE library_handle_ = nullptr;
#else
    void* library_handle_ = nullptr;
#endif

    // PKCS#11 function pointers
    CK_FUNCTION_LIST* functions_ = nullptr;

    // Session management
    CK_SLOT_ID slot_id_ = 0;
    std::string token_label_;
    std::string key_label_;              // Guarded by key_cache_.mutex once constructed.
    std::atomic<bool> initialized_{false};
    std::atomic<bool> authenticated_{false};
    bool require_fips_ = true;           // Reported by get_status() only; never enforced.

    // Cryptoki state belongs to the process, not to one PKCS11HSM. Each
    // module counts its users process-wide; C_Finalize runs when the last one
    // goes, and only if a PKCS11HSM initialised it. Finalising whenever the
    // instance that happened to call C_Initialize died broke every other
    // instance using the same module (auditor, Phase 2e).
    struct CryptokiUsers {
        std::size_t users             = 0;
        bool        initialized_by_us = false;
    };
    // Leaked on purpose: instances with static storage may outlive any
    // function-local static map.
    static std::mutex& cryptoki_mutex() {
        static auto* m = new std::mutex;
        return *m;
    }
    static std::unordered_map<const CK_FUNCTION_LIST*, CryptokiUsers>& cryptoki_users() {
        static auto* users = new std::unordered_map<const CK_FUNCTION_LIST*, CryptokiUsers>;
        return *users;
    }

    void acquire_cryptoki() {
        std::lock_guard<std::mutex> lock(cryptoki_mutex());
        CryptokiUsers& entry = cryptoki_users()[functions_];
        if (entry.users == 0) {
            // The session pool calls the module from several threads.
            CK_C_INITIALIZE_ARGS init_args{};
            init_args.flags = CKF_OS_LOCKING_OK;
            const CK_RV rv = functions_->C_Initialize(&init_args);
            if (rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
                cryptoki_users().erase(functions_);
                throw HSMError("C_Initialize failed");
            }
            // Already initialised by something else in this process: that
            // code owns it, so never finalise it from here.
            entry.initialized_by_us = (rv == CKR_OK);
        }
        ++entry.users;
    }

    void release_cryptoki() noexcept {
        std::lock_guard<std::mutex> lock(cryptoki_mutex());
        const auto it = cryptoki_users().find(functions_);
        if (it == cryptoki_users().end()) return;
        if (--it->second.users == 0) {
            if (it->second.initialized_by_us) functions_->C_Finalize(nullptr);
            cryptoki_users().erase(it);
        }
    }

    // Login state is per application and token, not per session or per
    // instance (PKCS#11 v2.40 §5.6). A C_Logout on any session logs out all
    // of them, so one instance logging out, or calling C_Logout on each of its
    // sessions in the destructor as before, logged out every other instance on
    // the same token. Logins are counted per (module, slot) instead, and
    // C_Logout runs only for the last authenticated instance.
    struct TokenKeyHash {
        std::size_t operator()(const std::pair<const CK_FUNCTION_LIST*, CK_SLOT_ID>& k) const noexcept {
            return std::hash<const void*>{}(k.first) ^ (std::hash<CK_SLOT_ID>{}(k.second) * 31u);
        }
    };
    struct TokenLogins {
        std::size_t users           = 0;
        bool        logged_in_by_us = false;  // False: someone outside PKCS11HSM logged in.
    };
    static std::unordered_map<std::pair<const CK_FUNCTION_LIST*, CK_SLOT_ID>, TokenLogins, TokenKeyHash>&
    token_logins() {
        static auto* logins =
            new std::unordered_map<std::pair<const CK_FUNCTION_LIST*, CK_SLOT_ID>, TokenLogins, TokenKeyHash>;
        return *logins;
    }

    /// Drop this instance's login, holding cryptoki_mutex for the whole step.
    /// No other instance can log in between the count reaching zero and the
    /// C_Logout. C_Logout runs only for the last instance, and only if the
    /// login was made by a PKCS11HSM, so a login made elsewhere in the process
    /// is left alone.
    void release_login(std::optional<CK_SESSION_HANDLE> session) noexcept {
        std::lock_guard<std::mutex> lock(cryptoki_mutex());
        const auto it = token_logins().find({functions_, slot_id_});
        if (it == token_logins().end()) return;
        if (--it->second.users > 0) return;
        const bool ours = it->second.logged_in_by_us;
        token_logins().erase(it);
        if (ours && session) functions_->C_Logout(*session);
    }

    // Session pool for high throughput
    struct SessionPool {
        std::deque<CK_SESSION_HANDLE> available_;
        std::deque<CK_SESSION_HANDLE> in_use_;
        std::mutex mutex_;
        std::condition_variable cv_;
        size_t max_sessions_ = 10;
        size_t min_sessions_ = 2;
    } session_pool_;

    // Key cache. Every field is guarded by `mutex`, and readers take a
    // KeySnapshot instead of touching fields directly. The old unlocked
    // `if (!valid)` check was a broken double-checked lock, and
    // generate_key() swaps the handles at run time.
    struct KeyCache {
        CK_OBJECT_HANDLE private_key_handle = 0;
        CK_OBJECT_HANDLE public_key_handle = 0;
        std::array<uint8_t, crypto_sign_PUBLICKEYBYTES> public_key{};
        bool has_public_key = false;
        bool valid = false;               // Handles loaded for key_label_.
        mutable std::mutex mutex;
    } key_cache_;

    struct KeySnapshot {
        CK_OBJECT_HANDLE private_key_handle = 0;
        CK_OBJECT_HANDLE public_key_handle = 0;
        std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>> public_key;
    };

    // Statistics
    std::atomic<uint64_t> sign_operations_{0};
    std::atomic<uint64_t> verify_operations_{0};
    std::atomic<uint64_t> failed_operations_{0};

    // Audit trail
    // Both members are mutable: log_audit() is declared const so it can be
    // called from const accessors (verify, get_status), and it pushes into
    // audit_trail_ as a logical side-effect of the const operation.
    mutable std::mutex audit_mutex_;
    mutable std::deque<AuditRecord> audit_trail_;
    size_t max_audit_records_ = 10000;

    /**
     * @brief Load PKCS#11 library
     */
    bool load_library(const std::string& library_path) {
#ifdef _WIN32
        library_handle_ = LoadLibraryA(library_path.c_str());
        if (!library_handle_) return false;

        // Through void(*)(): the documented way to convert FARPROC without
        // -Wcast-function-type noise.
        auto get_function_list = reinterpret_cast<CK_C_GetFunctionList>(
            reinterpret_cast<void (*)()>(GetProcAddress(library_handle_, "C_GetFunctionList")));
#else
        library_handle_ = dlopen(library_path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!library_handle_) return false;

        auto get_function_list = reinterpret_cast<CK_C_GetFunctionList>(
            dlsym(library_handle_, "C_GetFunctionList"));
#endif

        if (!get_function_list) return false;

        CK_RV rv = get_function_list(&functions_);
        return (rv == CKR_OK && functions_ != nullptr);
    }

    /**
     * @brief Unload PKCS#11 library
     */
    void unload_library() {
        if (library_handle_) {
#ifdef _WIN32
            FreeLibrary(library_handle_);
#else
            dlclose(library_handle_);
#endif
            library_handle_ = nullptr;
            functions_ = nullptr;
        }
    }

    /**
     * @brief Find HSM slot by token label
     */
    CK_SLOT_ID find_slot_by_token(const std::string& token_label) {
        CK_ULONG slot_count = 0;
        CK_RV rv = functions_->C_GetSlotList(CK_TRUE, nullptr, &slot_count);
        if (rv != CKR_OK || slot_count == 0) {
            throw HSMError("No PKCS#11 slots available");
        }

        std::vector<CK_SLOT_ID> slots(slot_count);
        rv = functions_->C_GetSlotList(CK_TRUE, slots.data(), &slot_count);
        if (rv != CKR_OK) {
            throw HSMError("Failed to enumerate PKCS#11 slots");
        }

        // Match the token label. This used to return slots[0] whatever the
        // label was, so with several tokens the keys went to the wrong one.
        if (token_label.size() > sizeof(CK_TOKEN_INFO::label)) {
            throw HSMError("PKCS#11 token label longer than 32 bytes: " + token_label);
        }
        std::optional<CK_SLOT_ID> match;
        for (CK_ULONG i = 0; i < slot_count; ++i) {
            CK_TOKEN_INFO info{};
            if (functions_->C_GetTokenInfo(slots[i], &info) != CKR_OK) continue;
            std::string label(reinterpret_cast<const char*>(info.label), sizeof(info.label));
            label.erase(label.find_last_not_of(std::string_view(" \0", 2)) + 1);  // Blank padding.
            if (label != token_label) continue;
            if (match) {
                throw HSMError("More than one PKCS#11 token is labelled: " + token_label);
            }
            match = slots[i];
        }
        if (!match) {
            throw HSMError("PKCS#11 token not found: " + token_label);
        }
        return *match;
    }

    /**
     * @brief Acquire session from pool
     */
    CK_SESSION_HANDLE acquire_session() {
        std::unique_lock<std::mutex> lock(session_pool_.mutex_);

        // Wait for available session
        session_pool_.cv_.wait(lock, [this] {
            return !session_pool_.available_.empty();
        });

        CK_SESSION_HANDLE session = session_pool_.available_.front();
        session_pool_.available_.pop_front();
        session_pool_.in_use_.push_back(session);

        return session;
    }

    /**
     * @brief Release session back to pool
     */
    void release_session(CK_SESSION_HANDLE session) {
        std::lock_guard<std::mutex> lock(session_pool_.mutex_);

        auto it = std::find(session_pool_.in_use_.begin(),
                           session_pool_.in_use_.end(), session);
        if (it != session_pool_.in_use_.end()) {
            session_pool_.in_use_.erase(it);
            session_pool_.available_.push_back(session);
            session_pool_.cv_.notify_one();
        }
    }

    /**
     * @brief Initialize session pool
     */
    void initialize_session_pool() {
        for (size_t i = 0; i < session_pool_.min_sessions_; ++i) {
            CK_SESSION_HANDLE session;
            CK_FLAGS flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;

            CK_RV rv = functions_->C_OpenSession(slot_id_, flags,
                                                nullptr, nullptr, &session);
            if (rv != CKR_OK) {
                throw HSMError("Failed to open PKCS#11 session");
            }

            session_pool_.available_.push_back(session);
        }
    }

    /**
     * @brief Find key object by label
     */
    CK_OBJECT_HANDLE find_key_object(CK_SESSION_HANDLE session,
                                     const std::string& label,
                                     CK_ULONG key_class) {
        std::vector<CK_BYTE> label_bytes(label.begin(), label.end());

        CK_ATTRIBUTE template_attrs[] = {
            {CKA_CLASS, &key_class, sizeof(key_class)},
            {CKA_LABEL, label_bytes.data(), static_cast<CK_ULONG>(label_bytes.size())}
        };

        CK_RV rv = functions_->C_FindObjectsInit(session, template_attrs, 2);
        if (rv != CKR_OK) {
            throw HSMError("C_FindObjectsInit failed");
        }

        CK_OBJECT_HANDLE object = 0;
        CK_ULONG count = 0;
        rv = functions_->C_FindObjects(session, &object, 1, &count);
        functions_->C_FindObjectsFinal(session);

        if (rv != CKR_OK || count == 0) {
            return 0; // Not found
        }

        return object;
    }

    /**
     * @brief Read an Ed25519 public key from CKA_EC_POINT.
     *
     * Modules return the point as a DER OCTET STRING (04 20 || 32 bytes);
     * some return the raw 32 bytes. Pre-provisioned keys used to be read
     * through CKA_VALUE, which an EC public key does not carry, so their
     * public key was never available (NKX-AUD-021).
     */
    std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>
    read_ed25519_public_key(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE handle) {
        CK_ATTRIBUTE point_query = {CKA_EC_POINT, nullptr, 0};
        CK_RV rv = functions_->C_GetAttributeValue(session, handle, &point_query, 1);
        if (rv != CKR_OK || point_query.ulValueLen == 0 || point_query.ulValueLen > 64) {
            throw PKCS11Error("C_GetAttributeValue(CKA_EC_POINT len)", rv);
        }
        std::vector<CK_BYTE> point_der(point_query.ulValueLen);
        point_query.pValue = point_der.data();
        rv = functions_->C_GetAttributeValue(session, handle, &point_query, 1);
        if (rv != CKR_OK) {
            throw PKCS11Error("C_GetAttributeValue(CKA_EC_POINT)", rv);
        }
        point_der.resize(point_query.ulValueLen);

        std::array<uint8_t, crypto_sign_PUBLICKEYBYTES> pk_raw{};
        if (point_der.size() == crypto_sign_PUBLICKEYBYTES) {
            std::memcpy(pk_raw.data(), point_der.data(), pk_raw.size());
        } else if (point_der.size() == 2 + crypto_sign_PUBLICKEYBYTES &&
                   point_der[0] == 0x04 &&
                   point_der[1] == crypto_sign_PUBLICKEYBYTES) {
            std::memcpy(pk_raw.data(), point_der.data() + 2, pk_raw.size());
        } else {
            throw HSMError("PKCS11HSM: unexpected CKA_EC_POINT encoding (len=" +
                           std::to_string(point_der.size()) + ")");
        }
        return pk_raw;
    }

    KeySnapshot snapshot_locked() const {
        KeySnapshot s;
        s.private_key_handle = key_cache_.private_key_handle;
        s.public_key_handle  = key_cache_.public_key_handle;
        if (key_cache_.has_public_key) s.public_key = key_cache_.public_key;
        return s;
    }

    /**
     * @brief Handles of the active key, loaded on first use.
     *
     * The pooled session is acquired before key_cache_.mutex is taken.
     * Waiting for a session while holding the cache lock could deadlock
     * against a thread that holds the last session and wants the cache lock,
     * which is exactly what generate_key() does.
     */
    KeySnapshot active_key() {
        {
            std::lock_guard<std::mutex> lock(key_cache_.mutex);
            if (key_cache_.valid) return snapshot_locked();
        }
        CK_SESSION_HANDLE session = acquire_session();
        KeySnapshot snap;
        try {
            std::lock_guard<std::mutex> lock(key_cache_.mutex);
            if (!key_cache_.valid) {
                const CK_OBJECT_HANDLE priv = find_key_object(session, key_label_, CKO_PRIVATE_KEY);
                if (priv == 0) {
                    throw HSMError("Private key not found: " + key_label_);
                }
                const CK_OBJECT_HANDLE pub = find_key_object(session, key_label_, CKO_PUBLIC_KEY);
                std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>> pk;
                if (pub != 0) pk = read_ed25519_public_key(session, pub);
                key_cache_.private_key_handle = priv;
                key_cache_.public_key_handle  = pub;
                key_cache_.has_public_key     = pk.has_value();
                if (pk) key_cache_.public_key = *pk;
                key_cache_.valid = true;
            }
            snap = snapshot_locked();
        } catch (...) {
            release_session(session);
            throw;
        }
        release_session(session);
        return snap;
    }

    std::string current_key_label() const {
        std::lock_guard<std::mutex> lock(key_cache_.mutex);
        return key_label_;
    }

    /**
     * @brief Log audit record
     */
    void log_audit(const std::string& operation, const std::string& result,
                  const std::optional<std::string>& error = std::nullopt) const {
        std::string label = current_key_label();  // Taken before audit_mutex_: no nested locks.
        std::lock_guard<std::mutex> lock(audit_mutex_);

        AuditRecord record;
        record.timestamp = std::chrono::system_clock::now();
        record.operation = operation;
        record.key_label = std::move(label);
        record.result = result;
        record.error_message = error;
        record.operator_id = "system"; // TODO: Get actual user ID

        audit_trail_.push_back(record);

        // Limit audit trail size
        if (audit_trail_.size() > max_audit_records_) {
            audit_trail_.pop_front();
        }
    }

public:
    /**
     * @brief Constructor
     * @param library_path Path to PKCS#11 library (.so/.dll)
     * @param token_label Token label (e.g., "My HSM Token")
     * @param key_label Key label on HSM
     * @param require_fips Operator-asserted label, copied into
     *        HSMStatus::fips_mode by get_status() and used for nothing else.
     *        It does not query the token, restrict mechanisms or refuse a
     *        slot: PKCS#11 v2.40 has no standard token flag that reports
     *        FIPS 140 validation or an approved mode, so this class cannot
     *        check one (NKX-AUD-023). Confirm a token's FIPS mode with the
     *        vendor's tools. Defaults to true, so get_status() reports
     *        fips_mode = true for any token unless the caller passes false.
     */
    PKCS11HSM(const std::string& library_path,
             const std::string& token_label,
             const std::string& key_label,
             bool require_fips = true)
        : token_label_(token_label),
          key_label_(key_label),
          require_fips_(require_fips) {

        // Security validation
        if (library_path.empty()) {
            throw HSMError("PKCS#11 library path cannot be empty");
        }
        if (token_label.empty()) {
            throw HSMError("Token label cannot be empty");
        }
        if (key_label.empty()) {
            throw HSMError("Key label cannot be empty");
        }

        // Load PKCS#11 library
        if (!load_library(library_path)) {
            throw HSMError("Failed to load PKCS#11 library: " + library_path);
        }

        // Initialize PKCS#11 (process-wide reference count per module).
        try {
            acquire_cryptoki();
        } catch (...) {
            unload_library();
            throw;
        }

        // Find slot
        try {
            slot_id_ = find_slot_by_token(token_label);
        } catch (...) {
            release_cryptoki();
            unload_library();
            throw;
        }

        // Initialize session pool
        try {
            initialize_session_pool();
        } catch (...) {
            release_cryptoki();
            unload_library();
            throw;
        }

        initialized_ = true;
        log_audit("INITIALIZE", "SUCCESS");
    }

    /**
     * @brief Destructor
     */
    ~PKCS11HSM() override {
        // Log out only if no other instance is still logged in to this token.
        // Closing our own sessions never logs the token out under another
        // instance that still has sessions open.
        std::lock_guard<std::mutex> lock(session_pool_.mutex_);
        if (authenticated_.exchange(false)) {
            std::optional<CK_SESSION_HANDLE> any;
            if (!session_pool_.available_.empty())   any = session_pool_.available_.front();
            else if (!session_pool_.in_use_.empty()) any = session_pool_.in_use_.front();
            release_login(any);
        }
        for (auto session : session_pool_.available_) {
            functions_->C_CloseSession(session);
        }
        for (auto session : session_pool_.in_use_) {
            functions_->C_CloseSession(session);
        }

        // Drop our use of the module; the last PKCS11HSM finalises it.
        if (functions_) {
            release_cryptoki();
        }

        unload_library();
        log_audit("FINALIZE", "SUCCESS");
    }

    // ==================== HSMInterface Implementation ====================

    std::array<uint8_t, crypto_sign_BYTES> sign(BytesView data) override {
        if (!initialized_) {
            throw HSMError("PKCS#11 HSM not initialized");
        }
        if (!authenticated_) {
            throw HSMError("Not authenticated to HSM");
        }

        const KeySnapshot keys = active_key();

        CK_SESSION_HANDLE session = acquire_session();

        try {
            // Initialize signing operation
            // Ed25519 keys use CKM_EDDSA (PKCS#11 v3.0+); CKM_ECDSA is for NIST P-curves only.
            CK_MECHANISM mechanism = {CKM_EDDSA, nullptr, 0};

            CK_RV rv = functions_->C_SignInit(session, &mechanism,
                                             keys.private_key_handle);
            if (rv != CKR_OK) {
                throw HSMError("C_SignInit failed");
            }

            // Perform signature
            std::array<uint8_t, crypto_sign_BYTES> signature{};
            CK_ULONG sig_len = static_cast<CK_ULONG>(signature.size());

            rv = functions_->C_Sign(session,
                                   const_cast<CK_BYTE*>(data.data()),
                                   static_cast<CK_ULONG>(data.size()),
                                   signature.data(), &sig_len);

            // A short signature would leave zero bytes in the returned array.
            if (rv != CKR_OK || sig_len != signature.size()) {
                failed_operations_++;
                log_audit("SIGN", "FAILURE", "C_Sign failed");
                throw HSMError("C_Sign failed");
            }

            sign_operations_++;
            log_audit("SIGN", "SUCCESS");

            release_session(session);
            return signature;

        } catch (...) {
            release_session(session);
            throw;
        }
    }

    bool verify(BytesView data, BytesView signature) override {
        if (!initialized_) return false;
        if (signature.size() != crypto_sign_BYTES) return false;

        KeySnapshot keys;
        try {
            keys = active_key();
        } catch (...) {
            return false;  // verify() reports failure; it does not throw.
        }

        if (keys.public_key_handle == 0) {
            return false; // No public key
        }

        CK_SESSION_HANDLE session = acquire_session();

        try {
            // Ed25519 keys use CKM_EDDSA (PKCS#11 v3.0+); CKM_ECDSA is for NIST P-curves only.
            CK_MECHANISM mechanism = {CKM_EDDSA, nullptr, 0};

            CK_RV rv = functions_->C_VerifyInit(session, &mechanism,
                                               keys.public_key_handle);
            if (rv != CKR_OK) {
                release_session(session);
                return false;
            }

            rv = functions_->C_Verify(session,
                                     const_cast<CK_BYTE*>(data.data()),
                                     static_cast<CK_ULONG>(data.size()),
                                     const_cast<CK_BYTE*>(signature.data()),
                                     static_cast<CK_ULONG>(signature.size()));

            verify_operations_++;
            release_session(session);

            bool result = (rv == CKR_OK);
            log_audit("VERIFY", result ? "SUCCESS" : "FAILURE");

            return result;

        } catch (...) {
            release_session(session);
            return false;
        }
    }

    std::optional<std::array<uint8_t, crypto_sign_PUBLICKEYBYTES>> get_public_key() override {
        try {
            return active_key().public_key;
        } catch (...) {
            return std::nullopt;
        }
    }

    bool has_key(const std::string& label) override {
        return initialized_ && (label == current_key_label());
    }

    std::vector<uint8_t> generate_random(size_t length) override {
        if (!initialized_) {
            throw HSMError("HSM not initialized");
        }

        CK_SESSION_HANDLE session = acquire_session();

        try {
            std::vector<uint8_t> random(length);

            CK_RV rv = functions_->C_GenerateRandom(session, random.data(),
                                                   static_cast<CK_ULONG>(length));

            if (rv != CKR_OK) {
                throw HSMError("C_GenerateRandom failed");
            }

            release_session(session);
            return random;

        } catch (...) {
            release_session(session);
            throw;
        }
    }

    bool is_healthy() override {
        if (!initialized_) return false;
        std::lock_guard<std::mutex> lock(session_pool_.mutex_);  // Was read unlocked.
        return !session_pool_.available_.empty() || !session_pool_.in_use_.empty();
    }

    // PKCS#11 Ed25519 key generation. Uses CKM_EC_EDWARDS_KEY_PAIR_GEN
    // (PKCS#11 v3.0+) with CKA_EC_PARAMS = id-Ed25519 OID DER. The new
    // public key is read back via C_GetAttributeValue(CKA_EC_POINT),
    // which returns the 32-byte point wrapped in a DER OctetString
    // (0x04 0x20 ...32 bytes...).
    //
    // After generation, the key handles populate key_cache_ and
    // key_label_ so subsequent sign() / get_public_key() calls use the
    // freshly generated key — the same swap-active-key behavior the
    // file_hsm.hpp FileHSM exposes, and the behavior KeyRotationManager
    // relies on (generate, then immediately use).
    KeyMetadata generate_key(const std::string& label,
                             const std::string& algorithm,
                             const KeyPolicy& policy) override {
        if (algorithm != "Ed25519") {
            throw HSMOperationNotSupportedError(
                "PKCS11HSM only supports Ed25519, got " + algorithm);
        }
        if (!initialized_) {
            throw HSMNotInitializedError();
        }

        // DER encoding of id-Ed25519 (RFC 8410 §3): 1.3.101.112
        // → 06 03 2B 65 70 (OID tag 06, length 3, bytes 2B 65 70).
        static const CK_BYTE kEd25519OidDer[] = {0x06, 0x03, 0x2B, 0x65, 0x70};

        // Public-key template
        CK_BBOOL ck_true = CK_TRUE;
        CK_BBOOL ck_false = CK_FALSE;
        CK_ULONG key_class_pub = CKO_PUBLIC_KEY;
        CK_ULONG key_class_priv = CKO_PRIVATE_KEY;
        CK_ULONG key_type = CKK_EC_EDWARDS;

        std::vector<CK_BYTE> label_bytes(label.begin(), label.end());
        // PKCS#11 uses CKA_ID as the key id; we set it to the label too
        // so token browsers like pkcs11-tool can find it predictably.
        std::vector<CK_BYTE> id_bytes = label_bytes;

        CK_ATTRIBUTE pub_template[] = {
            {CKA_CLASS,      &key_class_pub,        sizeof(key_class_pub)},
            {CKA_KEY_TYPE,   &key_type,             sizeof(key_type)},
            {CKA_TOKEN,      &ck_true,              sizeof(ck_true)},
            {CKA_LABEL,      label_bytes.data(),    static_cast<CK_ULONG>(label_bytes.size())},
            {CKA_ID,         id_bytes.data(),       static_cast<CK_ULONG>(id_bytes.size())},
            {CKA_EC_PARAMS,  const_cast<CK_BYTE*>(kEd25519OidDer), sizeof(kEd25519OidDer)},
            {CKA_VERIFY,     &ck_true,              sizeof(ck_true)},
        };

        // Private-key template. extractable=false / sensitive=true keep
        // the SK on the token; policy.allow_export flips CKA_EXTRACTABLE
        // back on for backup workflows. Both default to the secure
        // posture if not specified.
        CK_BBOOL ck_sensitive   = policy.sensitive ? CK_TRUE : CK_FALSE;
        CK_BBOOL ck_extractable = policy.extractable ? CK_TRUE : CK_FALSE;

        CK_ATTRIBUTE priv_template[] = {
            {CKA_CLASS,      &key_class_priv,       sizeof(key_class_priv)},
            {CKA_KEY_TYPE,   &key_type,             sizeof(key_type)},
            {CKA_TOKEN,      &ck_true,              sizeof(ck_true)},
            {CKA_PRIVATE,    &ck_true,              sizeof(ck_true)},
            {CKA_LABEL,      label_bytes.data(),    static_cast<CK_ULONG>(label_bytes.size())},
            {CKA_ID,         id_bytes.data(),       static_cast<CK_ULONG>(id_bytes.size())},
            {CKA_SIGN,       &ck_true,              sizeof(ck_true)},
            {CKA_SENSITIVE,  &ck_sensitive,         sizeof(ck_sensitive)},
            {CKA_EXTRACTABLE,&ck_extractable,       sizeof(ck_extractable)},
        };
        (void)ck_false;  // reserved for future template variants

        CK_MECHANISM mech = {CKM_EC_EDWARDS_KEY_PAIR_GEN, nullptr, 0};

        CK_SESSION_HANDLE session = acquire_session();
        CK_OBJECT_HANDLE pub_handle = 0, priv_handle = 0;

        try {
            CK_RV rv = functions_->C_GenerateKeyPair(
                session, &mech,
                pub_template,  sizeof(pub_template)  / sizeof(pub_template[0]),
                priv_template, sizeof(priv_template) / sizeof(priv_template[0]),
                &pub_handle, &priv_handle);
            if (rv != CKR_OK) {
                throw PKCS11Error("C_GenerateKeyPair", rv);
            }

            // Cache the 32-byte public key from CKA_EC_POINT.
            const auto pk_raw = read_ed25519_public_key(session, pub_handle);

            // Activate the new key in the cache so subsequent sign()
            // and get_public_key() use it. Old handles are not destroyed
            // — KeyRotationManager keeps them around for archived
            // decrypt operations. The label switches under the same lock.
            {
                std::lock_guard<std::mutex> ck(key_cache_.mutex);
                key_cache_.public_key_handle  = pub_handle;
                key_cache_.private_key_handle = priv_handle;
                key_cache_.public_key         = pk_raw;
                key_cache_.has_public_key     = true;
                key_cache_.valid              = true;
                key_label_                    = label;
            }

            release_session(session);

            KeyMetadata md;
            md.label = label;
            md.key_id = label;  // CKA_ID is the label
            md.algorithm = algorithm;
            md.policy = policy;
            md.created_at = std::chrono::system_clock::now();
            if (policy.max_lifetime.count() > 0) {
                md.expires_at = md.created_at + policy.max_lifetime;
            }
            md.is_active = true;
            return md;

        } catch (...) {
            release_session(session);
            throw;
        }
    }

    HSMStatus get_status() const override {
        HSMStatus status;
        status.initialized = initialized_;
        status.authenticated = authenticated_;
        status.fips_mode = require_fips_;
        status.firmware_version = "Unknown"; // TODO: Query from HSM
        status.serial_number = token_label_;
        status.last_health_check = std::chrono::system_clock::now();

        return status;
    }

    std::vector<AuditRecord> get_audit_trail(
        std::optional<std::chrono::system_clock::time_point> start,
        std::optional<std::chrono::system_clock::time_point> end) const override {

        std::lock_guard<std::mutex> lock(audit_mutex_);

        if (!start && !end) {
            return {audit_trail_.begin(), audit_trail_.end()};
        }

        std::vector<AuditRecord> filtered;
        for (const auto& record : audit_trail_) {
            if (start && record.timestamp < *start) continue;
            if (end && record.timestamp > *end) continue;
            filtered.push_back(record);
        }

        return filtered;
    }

    bool authenticate(std::string& pin) override {
        if (!initialized_) {
            return false;
        }

        CK_SESSION_HANDLE session = acquire_session();

        try {
            CK_RV rv = CKR_GENERAL_ERROR;
            {
                // The token's login state and its count change together.
                std::lock_guard<std::mutex> lock(cryptoki_mutex());
                rv = functions_->C_Login(session, CKU_USER,
                                         reinterpret_cast<CK_BYTE*>(pin.data()),
                                         static_cast<CK_ULONG>(pin.size()));
                // Count each instance once, however often it authenticates.
                if ((rv == CKR_OK || rv == CKR_USER_ALREADY_LOGGED_IN) && !authenticated_.exchange(true)) {
                    TokenLogins& entry = token_logins()[{functions_, slot_id_}];
                    if (entry.users == 0) entry.logged_in_by_us = (rv == CKR_OK);
                    ++entry.users;
                }
            }

            // Zero PIN immediately
            side_channel::secure_zero_memory(pin.data(), pin.size());
            pin.clear();

            if (rv == CKR_OK || rv == CKR_USER_ALREADY_LOGGED_IN) {
                log_audit("AUTHENTICATE", "SUCCESS");
                release_session(session);
                return true;
            }

            log_audit("AUTHENTICATE", "FAILURE", "PIN incorrect or locked");
            release_session(session);
            return false;

        } catch (...) {
            side_channel::secure_zero_memory(pin.data(), pin.size());
            pin.clear();
            release_session(session);
            return false;
        }
    }

    void logout() override {
        if (!initialized_) return;
        if (!authenticated_.exchange(false)) return;  // Not logged in through this instance.

        // Another instance may still rely on the shared token login. The
        // session is taken before cryptoki_mutex, never while holding it.
        CK_SESSION_HANDLE session = acquire_session();
        release_login(session);
        release_session(session);
        log_audit("LOGOUT", "SUCCESS");
    }
};

} // namespace hsm
} // namespace nocturne

