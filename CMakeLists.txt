cmake_minimum_required(VERSION 3.20)
project(nocturne-kx VERSION 4.0.0 LANGUAGES CXX C)  # Added C for liboqs

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ============================================================================
# OPTIONS
# ============================================================================
option(ENABLE_PQC "Enable Post-Quantum Cryptography support" ON)
option(ENABLE_TLS_TRANSPORT "Enable TCP/TLS transport adapter (OpenSSL)" ON)
option(BUILD_TESTS "Build tests" OFF)
option(BUILD_FUZZER "Build fuzzer" OFF)
option(BUILD_LIBOQS "Build the pinned liboqs release from source even if a system liboqs is installed" OFF)

# Hardening / LTO / sanitizers — all opt-in, used by the Dockerfile
# to produce the hardened distroless build. Off by default so casual `cmake
# -B build && cmake --build build` keeps working on developer machines.
option(ENABLE_HARDENING "Enable security hardening flags (RELRO, CET, stack-protector, _FORTIFY_SOURCE)" OFF)
option(ENABLE_LTO "Enable Link-Time Optimization" OFF)
option(ENABLE_SANITIZERS "Enable AddressSanitizer + UndefinedBehaviorSanitizer" OFF)

# ============================================================================
# COMPILER FLAGS
# ============================================================================
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -O3 -DNDEBUG")

# Windows: <windows.h> pulls in <wingdi.h>, whose ERROR macro (0) breaks the
# Severity::ERROR / AuditSeverity::ERROR enumerators. Nothing here uses GDI.
if(WIN32)
    add_compile_definitions(NOGDI)
endif()

# Hardening flags (used by the production/Dockerfile build path).
# MIL-STD-style hardening: full RELRO, NX stack, stack canaries, fortified
# libc, deterministic integer overflow, plus Intel CET on x86_64.
if(ENABLE_HARDENING)
    set(NOCTURNE_HARDENING_FLAGS
        -D_FORTIFY_SOURCE=2
        -fstack-protector-strong
        -fPIE
        -Wl,-z,relro
        -Wl,-z,now
        -Wl,-z,noexecstack
        -fno-delete-null-pointer-checks
        -fwrapv
    )
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
        list(APPEND NOCTURNE_HARDENING_FLAGS -fcf-protection=full)
    endif()
    add_compile_options(${NOCTURNE_HARDENING_FLAGS})
    add_link_options(-pie ${NOCTURNE_HARDENING_FLAGS})
endif()

# There is no FIPS 140-3 mode (NKX-AUD-023). libsodium and liboqs are not
# validated modules, and X25519 key agreement, XChaCha20-Poly1305, BLAKE2b
# and Argon2id are not FIPS-approved algorithms. ENABLE_FIPS used to define a
# macro that no code read; a build that still asks for it is told so instead.
if(ENABLE_FIPS)
    message(WARNING "ENABLE_FIPS is ignored: Nocturne-KX has no FIPS 140-3 mode "
                    "(libsodium and liboqs are not FIPS-validated modules).")
endif()

if(ENABLE_LTO AND NOT BUILD_FUZZER)
    set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()

if(ENABLE_SANITIZERS)
    set(NOCTURNE_SANITIZER_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer)
    add_compile_options(${NOCTURNE_SANITIZER_FLAGS})
    add_link_options(${NOCTURNE_SANITIZER_FLAGS})
endif()

# ============================================================================
# DEPENDENCIES
# ============================================================================

# Read `#define <macro> "<version>"` from <header> into <out_var>. Stops the
# configuration when the header or the macro is missing, or when the version
# is older than <minimum>, so a build never silently uses an unsupported
# dependency (NKX-AUD-028).
function(nocturne_require_header_version out_var name header macro minimum)
    set(_version "")
    if(EXISTS "${header}")
        file(STRINGS "${header}" _define LIMIT_COUNT 1
             REGEX "^[ \t]*#[ \t]*define[ \t]+${macro}[ \t]+\"[^\"]+\"")
        if(_define MATCHES "\"([^\"]+)\"")
            set(_version "${CMAKE_MATCH_1}")
        endif()
    endif()
    if(_version STREQUAL "")
        message(FATAL_ERROR "Cannot read ${macro} from ${header}; "
                            "${name} >= ${minimum} is required.")
    endif()
    if(_version VERSION_LESS minimum)
        message(FATAL_ERROR "${name} ${_version} (${header}) is too old; "
                            "${name} >= ${minimum} is required.")
    endif()
    set(${out_var} "${_version}" PARENT_SCOPE)
endfunction()

# libsodium (required). 1.0.18 is the documented minimum (README).
set(NOCTURNE_LIBSODIUM_MIN_VERSION 1.0.18)
if(WIN32)
    # Windows: Try vcpkg or manual paths
    find_library(SODIUM_LIBRARY NAMES sodium libsodium PATHS
        "C:/vcpkg/installed/x64-windows/lib"
        "$ENV{VCPKG_ROOT}/installed/x64-windows/lib"
    )
    find_path(SODIUM_INCLUDE_DIR sodium.h PATHS
        "C:/vcpkg/installed/x64-windows/include"
        "$ENV{VCPKG_ROOT}/installed/x64-windows/include"
    )

    if(SODIUM_LIBRARY AND SODIUM_INCLUDE_DIR)
        nocturne_require_header_version(SODIUM_VERSION libsodium
            "${SODIUM_INCLUDE_DIR}/sodium/version.h" SODIUM_VERSION_STRING
            ${NOCTURNE_LIBSODIUM_MIN_VERSION})
        set(SODIUM_LIBRARIES ${SODIUM_LIBRARY})
        set(SODIUM_INCLUDE_DIRS ${SODIUM_INCLUDE_DIR})
        message(STATUS "Found libsodium ${SODIUM_VERSION}: ${SODIUM_LIBRARY}")
    else()
        message(WARNING "libsodium not found on Windows. Install via vcpkg:")
        message(WARNING "  vcpkg install libsodium:x64-windows")
    endif()
else()
    # Unix: Use pkg-config
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SODIUM REQUIRED libsodium>=${NOCTURNE_LIBSODIUM_MIN_VERSION})
endif()

# OpenSSL (TLS transport adapter) - optional
# When found, src/tcp_tls_transport.hpp can be used, the
# tcp-tls-transport-test target is wired up, and the main CLI gains the
# tls-send / tls-recv subcommands (so nocturne-kx links OpenSSL too).
if(ENABLE_TLS_TRANSPORT)
    find_package(OpenSSL QUIET)
    # The transport needs OpenSSL 3.0 or later (SSL_get0_peer_certificate);
    # an older one turns it off here instead of failing the build (Review
    # TLS-7). The version is compared here rather than passed to
    # find_package(): in config mode, OpenSSL's OpenSSLConfigVersion.cmake
    # refuses a request below its own major version, so asking for 3.0
    # would turn OpenSSL 4 away.
    if(OpenSSL_FOUND AND OPENSSL_VERSION AND OPENSSL_VERSION VERSION_LESS 3.0)
        message(STATUS "OpenSSL ${OPENSSL_VERSION} is older than 3.0; TLS transport adapter disabled.")
        set(ENABLE_TLS_TRANSPORT OFF)
    elseif(OpenSSL_FOUND)
        message(STATUS "Found OpenSSL: ${OPENSSL_VERSION} (${OPENSSL_SSL_LIBRARY})")
        add_compile_definitions(NOCTURNE_ENABLE_TLS_TRANSPORT)
    else()
        message(STATUS "OpenSSL not found; TLS transport adapter disabled.")
        set(ENABLE_TLS_TRANSPORT OFF)
    endif()
endif()

# liboqs (Post-Quantum Cryptography) - optional but recommended
# Override discovery with -DLIBOQS_ROOT=<path> or the LIBOQS_ROOT env var;
# -DBUILD_LIBOQS=ON skips discovery and builds the pinned release below.
if(ENABLE_PQC)
    # Oldest liboqs whose "ML-DSA-87" is the final FIPS 204 algorithm. 0.10 and
    # 0.11 ship the draft under the same name, so their signatures do not
    # interoperate with ours.
    set(NOCTURNE_LIBOQS_MIN_VERSION 0.12.0)
    # Release built by the fallback below, and the first one without the
    # advisories published against 0.15.0 and older.
    set(NOCTURNE_LIBOQS_PINNED_VERSION 0.16.0)

    set(LIBOQS_ROOT "" CACHE PATH "Optional root of a prebuilt liboqs install (contains include/ and lib/)")
    if(NOT LIBOQS_ROOT AND DEFINED ENV{LIBOQS_ROOT})
        set(LIBOQS_ROOT "$ENV{LIBOQS_ROOT}")
    endif()

    set(_LIBOQS_HINT_LIB_DIRS "")
    set(_LIBOQS_HINT_INC_DIRS "")
    if(LIBOQS_ROOT)
        list(APPEND _LIBOQS_HINT_LIB_DIRS
            "${LIBOQS_ROOT}/lib"
            "${LIBOQS_ROOT}/lib/Release"
            "${LIBOQS_ROOT}/build/lib"
            "${LIBOQS_ROOT}/build/lib/Release"
        )
        list(APPEND _LIBOQS_HINT_INC_DIRS
            "${LIBOQS_ROOT}/include"
            "${LIBOQS_ROOT}/build/include"
        )
    endif()

    # First try to find system-installed (or LIBOQS_ROOT-pointed) liboqs.
    if(NOT BUILD_LIBOQS)
        find_library(LIBOQS_LIBRARY NAMES oqs
            HINTS ${_LIBOQS_HINT_LIB_DIRS}
            PATHS "/usr/local/lib" "/usr/lib"
        )

        find_path(LIBOQS_INCLUDE_DIR oqs/oqs.h
            HINTS ${_LIBOQS_HINT_INC_DIRS}
            PATHS "/usr/local/include" "/usr/include"
        )
    endif()

    if(NOT BUILD_LIBOQS AND LIBOQS_LIBRARY AND LIBOQS_INCLUDE_DIR)
        message(STATUS "Found system liboqs: ${LIBOQS_LIBRARY}")
        message(STATUS "liboqs include: ${LIBOQS_INCLUDE_DIR}")
        set(_LIBOQS_CONFIG_HEADER "${LIBOQS_INCLUDE_DIR}/oqs/oqsconfig.h")
        set(LIBOQS_FOUND TRUE)
    else()
        # Build the pinned release from source. URL_HASH pins the exact
        # archive bytes, so a moved tag or a tampered download fails the
        # configure step instead of being compiled in.
        message(STATUS "Building liboqs ${NOCTURNE_LIBOQS_PINNED_VERSION} from source...")
        include(FetchContent)
        if(POLICY CMP0135)
            cmake_policy(SET CMP0135 NEW)  # extracted files get the extraction time
        endif()

        FetchContent_Declare(
            liboqs
            # liboqs 0.16.0: tag 0.16.0 = commit 5a1a854b0dc9f2141bdc771c555ee60c37950183
            URL      https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.tar.gz
            URL_HASH SHA256=162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae
        )

        # Configure liboqs build options
        set(OQS_USE_OPENSSL OFF CACHE BOOL "Use OpenSSL" FORCE)
        set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "Build only library" FORCE)
        # Portable code with run-time CPU dispatch; OFF compiles for the build
        # machine's CPU (-march=native), and the binary can die with SIGILL on
        # an older one.
        set(OQS_DIST_BUILD ON CACHE BOOL "Distribution build" FORCE)
        # Only the algorithms Nocturne-KX calls (src/pqc/kem/mlkem_wrapper.hpp,
        # src/pqc/sig/mldsa_wrapper.hpp); every other scheme stays out of the
        # binary, together with its advisories.
        set(OQS_MINIMAL_BUILD "KEM_ml_kem_1024;SIG_ml_dsa_87" CACHE STRING "liboqs algorithms to build" FORCE)
        set(OQS_ENABLE_TEST_CONSTANT_TIME OFF CACHE BOOL "Disable constant time tests" FORCE)

        # Fetch and build liboqs
        FetchContent_MakeAvailable(liboqs)

        # Set variables for linking
        set(LIBOQS_LIBRARY oqs)
        # Include both build directory (generated headers) and source directory
        set(LIBOQS_INCLUDE_DIR ${liboqs_BINARY_DIR}/include ${liboqs_SOURCE_DIR}/src)
        set(_LIBOQS_CONFIG_HEADER "${liboqs_BINARY_DIR}/include/oqs/oqsconfig.h")
        set(LIBOQS_FOUND TRUE)

        message(STATUS "liboqs built from source successfully")
    endif()

    nocturne_require_header_version(LIBOQS_VERSION liboqs
        "${_LIBOQS_CONFIG_HEADER}" OQS_VERSION_TEXT ${NOCTURNE_LIBOQS_MIN_VERSION})
    message(STATUS "liboqs version: ${LIBOQS_VERSION}")
    if(LIBOQS_VERSION VERSION_LESS NOCTURNE_LIBOQS_PINNED_VERSION)
        message(WARNING
            "liboqs ${LIBOQS_VERSION} is older than ${NOCTURNE_LIBOQS_PINNED_VERSION}, which "
            "fixes published advisories (CVE-2026-44518, CVE-2026-44519, CVE-2026-46344, "
            "CVE-2026-47738) in schemes a full liboqs build ships. ML-KEM-1024 and ML-DSA-87, "
            "the only schemes Nocturne-KX calls, are not affected. Upgrade liboqs, or "
            "configure with -DBUILD_LIBOQS=ON to build the pinned release.")
    endif()
endif()

# ============================================================================
# SOURCE FILES
# ============================================================================

# Core sources
# Note: kem_interface.cpp and kem_factory.cpp are always compiled because the
# CLI links against KEMFactory unconditionally (it's the dispatch point for
# --kem x25519|hybrid|mlkem). The factory itself gates the PQC backends with
# #ifdef NOCTURNE_ENABLE_PQC and throws a clear error if a PQC algorithm is
# requested in a non-PQC build, so the X25519-only build still works.
set(NOCTURNE_CORE_SOURCES
    nocturne-kx.cpp
    src/double_ratchet.hpp
    src/handshake.hpp
    src/transport.hpp
    src/core/side_channel.cpp
    src/core/file_io.cpp
    src/protocol/packet.cpp
    src/protocol/messaging.cpp
    src/security/inline/audit_logger.cpp
    src/security/inline/memory_protection.cpp
    src/security/inline/replay_db.cpp
    src/pqc/kem/kem_interface.cpp
    src/pqc/kem/kem_factory.cpp
    src/pqc/sig/sig_interface.cpp
    src/pqc/sig/sig_factory.cpp
)

# PQC backend headers are header-only and pulled in via NOCTURNE_ENABLE_PQC.
if(ENABLE_PQC)
    set(NOCTURNE_PQC_SOURCES "")  # mlkem_wrapper.hpp / hybrid_kem.hpp are header-only
    add_compile_definitions(NOCTURNE_ENABLE_PQC)
else()
    set(NOCTURNE_PQC_SOURCES "")
endif()

# ============================================================================
# MAIN EXECUTABLE
# ============================================================================
if(NOT BUILD_FUZZER)
    add_executable(nocturne-kx ${NOCTURNE_CORE_SOURCES} ${NOCTURNE_PQC_SOURCES})

    # Include directories
    target_include_directories(nocturne-kx PRIVATE
        ${SODIUM_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )

    if(ENABLE_PQC)
        target_include_directories(nocturne-kx PRIVATE ${LIBOQS_INCLUDE_DIR})
    endif()

    # Link libraries
    target_link_libraries(nocturne-kx ${SODIUM_LIBRARIES})

    # PKCS#11 HSM backend uses dlopen/dlsym (Linux) or LoadLibrary (Windows).
    # CMAKE_DL_LIBS resolves to "dl" on Linux/Alpine and "" on Windows
    # (where kernel32 is auto-linked by MSVC).
    target_link_libraries(nocturne-kx ${CMAKE_DL_LIBS})

    # Winsock: only MSVC honours the headers' #pragma comment(lib, "Ws2_32.lib"),
    # so MinGW and Clang need the import library named explicitly.
    if(WIN32)
        target_link_libraries(nocturne-kx ws2_32)
    endif()

    # tls-send / tls-recv subcommands use src/tcp_tls_transport.hpp, which
    # on Windows also reads the system ROOT store (CryptoAPI, crypt32).
    if(ENABLE_TLS_TRANSPORT)
        target_link_libraries(nocturne-kx OpenSSL::SSL OpenSSL::Crypto)
        if(WIN32)
            target_link_libraries(nocturne-kx crypt32)
        endif()
    endif()

    if(ENABLE_PQC)
        target_link_libraries(nocturne-kx ${LIBOQS_LIBRARY})

        # Windows: Add bcrypt for liboqs random number generation
        if(WIN32)
            target_link_libraries(nocturne-kx bcrypt)
        endif()
    endif()

    # Compile options
    target_compile_options(nocturne-kx PRIVATE ${SODIUM_CFLAGS_OTHER})
endif()

# ============================================================================
# TESTS
# ============================================================================
if(BUILD_TESTS)
    enable_testing()

    # Find Catch2
    find_package(Catch2 3 QUIET)
    if(Catch2_FOUND)
        # Test executable. Like the fuzzer, test_main.cpp #includes nocturne-kx.cpp
        # whole, so it inherits the encrypt_packet_kem / decrypt_packet_kem
        # references to KEMFactory and needs the KEM sources linked in.
        add_executable(nocturne-tests
            tests/test_main.cpp
            src/core/side_channel.cpp
            src/protocol/packet.cpp
            src/protocol/messaging.cpp
            src/security/inline/audit_logger.cpp
            src/security/inline/memory_protection.cpp
            src/security/inline/replay_db.cpp
            src/core/file_io.cpp
            src/pqc/kem/kem_interface.cpp
            src/pqc/kem/kem_factory.cpp
            src/pqc/sig/sig_interface.cpp
            src/pqc/sig/sig_factory.cpp
        )
        target_link_libraries(nocturne-tests PRIVATE Catch2::Catch2 ${SODIUM_LIBRARIES} ${CMAKE_DL_LIBS})
        target_include_directories(nocturne-tests PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )

        # When PQC is on, kem_factory.cpp pulls in mlkem_wrapper.hpp, which
        # includes <oqs/oqs.h>. Mirror the main target's PQC wiring so the
        # test binary can compile and link the PQC backends.
        if(ENABLE_PQC)
            target_include_directories(nocturne-tests PRIVATE ${LIBOQS_INCLUDE_DIR})
            target_link_libraries(nocturne-tests PRIVATE ${LIBOQS_LIBRARY})
            if(WIN32)
                target_link_libraries(nocturne-tests PRIVATE bcrypt)
            endif()
        endif()

        # Register tests
        include(CTest)
        if(COMMAND catch_discover_tests)
            catch_discover_tests(nocturne-tests)
        else()
            add_test(NAME nocturne-tests COMMAND nocturne-tests)
        endif()
    else()
        message(WARNING "Catch2 not found, tests will be disabled")
    endif()

    # Additional comprehensive test suites
    if(Catch2_FOUND)
        # HSM comprehensive tests
        add_executable(hsm-comprehensive-test
            tests/hsm/test_hsm_comprehensive.cpp
            src/core/side_channel.cpp
        )
        target_link_libraries(hsm-comprehensive-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(hsm-comprehensive-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME hsm-comprehensive-test COMMAND hsm-comprehensive-test)

        # Side-channel protection tests
        add_executable(side-channel-test
            tests/core/test_side_channel.cpp
            src/core/side_channel.cpp
        )
        target_link_libraries(side-channel-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(side-channel-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME side-channel-test COMMAND side-channel-test)

        # Secure allocator regression tests (NKX-AUD-002).
        add_executable(memory-protection-test
            tests/security/test_memory_protection.cpp
            src/security/inline/memory_protection.cpp
        )
        target_link_libraries(memory-protection-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(memory-protection-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME memory-protection-test COMMAND memory-protection-test)

        # Foundation tests (P5.0/P5.1) — error/result/byte_span/flags/types.
        # types.hpp pulls in <sodium.h> for the libsodium-derived KeyPair
        # sizes (crypto_kx_*BYTES, crypto_sign_*BYTES), so the test
        # target needs the sodium link even though the headers don't
        # call any sodium function directly.
        add_executable(core-foundation-test
            tests/core/test_error_result.cpp
        )
        target_link_libraries(core-foundation-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(core-foundation-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME core-foundation-test COMMAND core-foundation-test)

        # Secret-holding types (NKX-AUD-030): move-only, noexcept moves that
        # wipe the source, wipe on destruction. Mostly static_asserts.
        add_executable(secret-types-test
            tests/core/test_secret_types.cpp
            src/core/side_channel.cpp
            src/pqc/kem/kem_interface.cpp
            src/pqc/sig/sig_interface.cpp
        )
        target_link_libraries(secret-types-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(secret-types-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME secret-types-test COMMAND secret-types-test)

        # CLI secret hygiene and input limits: owner-only, atomically
        # written key files (NKX-AUD-017), capped reads (NKX-AUD-031), the
        # in-process FileHSM passphrase, and global options on either side
        # of the subcommand (NKX-AUD-019).
        add_executable(cli-secrets-test
            tests/core/test_file_io.cpp
            tests/cli/test_cli_options.cpp
            src/core/file_io.cpp
            src/core/side_channel.cpp
            src/security/inline/memory_protection.cpp
        )
        target_link_libraries(cli-secrets-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(cli-secrets-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        # Compiles the switches of src/core/file_io_testing.hpp into this
        # target's copy of file_io.cpp, so StagedFile can be run as on FAT,
        # exFAT or an SMB share. No other target has them.
        target_compile_definitions(cli-secrets-test PRIVATE NOCTURNE_FILE_IO_TESTING)
        add_test(NAME cli-secrets-test COMMAND cli-secrets-test)

        # Protocol integration tests
        add_executable(protocol-integration-test
            tests/protocol/test_integration.cpp
            src/core/side_channel.cpp
        )
        target_link_libraries(protocol-integration-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(protocol-integration-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME protocol-integration-test COMMAND protocol-integration-test)

        # Double Ratchet (header-only) — functional, adversarial and
        # randomized-network end-to-end tests.
        add_executable(double-ratchet-test
            tests/protocol/test_double_ratchet.cpp
        )
        target_link_libraries(double-ratchet-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(double-ratchet-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME double-ratchet-test COMMAND double-ratchet-test)

        # Handshake v2 (SIGMA-I style): key agreement, identity binding
        # (NKX-AUD-009), key confirmation and tamper resistance.
        add_executable(handshake-test
            tests/protocol/test_handshake.cpp
        )
        target_link_libraries(handshake-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(handshake-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME handshake-test COMMAND handshake-test)

        # Packet v4 header authentication + replay-DB semantics, exercised
        # through the production encrypt/decrypt entry points, and the stored
        # golden packets that decrypt must keep reading.
        add_executable(packet-security-test
            tests/protocol/test_packet_security.cpp
            tests/protocol/test_packet_golden.cpp
            src/core/side_channel.cpp
            src/core/file_io.cpp
            src/protocol/packet.cpp
            src/protocol/messaging.cpp
            src/security/inline/audit_logger.cpp
            src/security/inline/memory_protection.cpp
            src/security/inline/replay_db.cpp
            src/pqc/kem/kem_interface.cpp
            src/pqc/kem/kem_factory.cpp
            src/pqc/sig/sig_interface.cpp
            src/pqc/sig/sig_factory.cpp
        )
        target_link_libraries(packet-security-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
            ${CMAKE_DL_LIBS}
        )
        target_include_directories(packet-security-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        if(ENABLE_PQC)
            target_include_directories(packet-security-test PRIVATE ${LIBOQS_INCLUDE_DIR})
            target_link_libraries(packet-security-test PRIVATE ${LIBOQS_LIBRARY})
            if(WIN32)
                target_link_libraries(packet-security-test PRIVATE bcrypt)
            endif()
        endif()
        add_test(NAME packet-security-test COMMAND packet-security-test)

        # SIEM connector network transport tests (P2.6) — UDP/TCP loopback
        # round-trip plus stub assertions for unwired transports.
        add_executable(security-siem-test
            tests/security/test_siem_connector.cpp
        )
        target_link_libraries(security-siem-test PRIVATE
            Catch2::Catch2WithMain
            ${SODIUM_LIBRARIES}
        )
        target_include_directories(security-siem-test PRIVATE
            ${SODIUM_INCLUDE_DIRS}
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        if(WIN32)
            target_link_libraries(security-siem-test PRIVATE Ws2_32)
        endif()
        # When TLS is on, siem_connector.hpp's SYSLOG_TLS branch is wired
        # against OpenSSL (P3 #14). The test target needs OpenSSL too,
        # otherwise the SYSLOG_TLS expectations in tests/security/
        # test_siem_connector.cpp can't even compile.
        if(ENABLE_TLS_TRANSPORT)
            target_link_libraries(security-siem-test PRIVATE
                OpenSSL::SSL
                OpenSSL::Crypto
            )
        endif()
        add_test(NAME security-siem-test COMMAND security-siem-test)

        # Frame codec + Session reliability layer (header-only, no network):
        # sequencing, retry-queue bounds, length checks (NKX-AUD-014).
        add_executable(transport-session-test
            tests/protocol/test_transport_session.cpp
        )
        target_link_libraries(transport-session-test PRIVATE Catch2::Catch2WithMain)
        target_include_directories(transport-session-test PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
        )
        add_test(NAME transport-session-test COMMAND transport-session-test)

        # TCP/TLS transport adapter tests (P2.5) — self-signed cert loopback,
        # mTLS handshake, and clean-close detection.
        if(ENABLE_TLS_TRANSPORT)
            add_executable(tcp-tls-transport-test
                tests/protocol/test_tcp_tls_transport.cpp
            )
            target_link_libraries(tcp-tls-transport-test PRIVATE
                Catch2::Catch2WithMain
                OpenSSL::SSL
                OpenSSL::Crypto
            )
            target_include_directories(tcp-tls-transport-test PRIVATE
                ${CMAKE_CURRENT_SOURCE_DIR}/src
            )
            if(WIN32)
                target_link_libraries(tcp-tls-transport-test PRIVATE Ws2_32 crypt32)
            endif()
            add_test(NAME tcp-tls-transport-test COMMAND tcp-tls-transport-test)
        endif()

        message(STATUS "Comprehensive test suites enabled")
    endif()

    # PQC-specific tests
    if(ENABLE_PQC)
        add_executable(pqc-basic-test tests/pqc/test_liboqs_basic.cpp)
        target_include_directories(pqc-basic-test PRIVATE ${LIBOQS_INCLUDE_DIR})
        target_link_libraries(pqc-basic-test PRIVATE ${LIBOQS_LIBRARY})

        if(WIN32)
            target_link_libraries(pqc-basic-test PRIVATE bcrypt)
        endif()

        add_test(NAME pqc-basic-test COMMAND pqc-basic-test)

        # PQC comprehensive tests with Catch2
        if(Catch2_FOUND)
            add_executable(pqc-comprehensive-test
                tests/pqc/test_pqc_vectors.cpp
                src/core/side_channel.cpp
                src/pqc/kem/kem_interface.cpp
                src/pqc/kem/kem_factory.cpp
            )
            target_link_libraries(pqc-comprehensive-test PRIVATE
                Catch2::Catch2WithMain
                ${SODIUM_LIBRARIES}
                ${LIBOQS_LIBRARY}
            )
            target_include_directories(pqc-comprehensive-test PRIVATE
                ${SODIUM_INCLUDE_DIRS}
                ${LIBOQS_INCLUDE_DIR}
                ${CMAKE_CURRENT_SOURCE_DIR}/src
            )

            if(WIN32)
                target_link_libraries(pqc-comprehensive-test PRIVATE bcrypt)
            endif()

            add_test(NAME pqc-comprehensive-test COMMAND pqc-comprehensive-test)
            message(STATUS "PQC comprehensive tests enabled")

            # HybridSig secret-key hygiene (NKX-AUD-030-R4). It replaces the
            # global operator new/delete to scan freed blocks, so it runs in
            # its own executable.
            add_executable(hybrid-sig-test
                tests/pqc/test_hybrid_sig.cpp
                src/core/side_channel.cpp
                src/pqc/sig/sig_interface.cpp
            )
            target_link_libraries(hybrid-sig-test PRIVATE
                Catch2::Catch2WithMain
                ${SODIUM_LIBRARIES}
                ${LIBOQS_LIBRARY}
            )
            target_include_directories(hybrid-sig-test PRIVATE
                ${SODIUM_INCLUDE_DIRS}
                ${LIBOQS_INCLUDE_DIR}
                ${CMAKE_CURRENT_SOURCE_DIR}/src
            )
            if(WIN32)
                target_link_libraries(hybrid-sig-test PRIVATE bcrypt)
            endif()
            add_test(NAME hybrid-sig-test COMMAND hybrid-sig-test)
        endif()

        message(STATUS "PQC tests enabled")
    endif()
endif()

# ============================================================================
# FUZZING
# ============================================================================
if(BUILD_FUZZER)
    # The fuzzer #includes nocturne-kx.cpp wholesale (NOCTURNE_FUZZER_BUILD
    # macro guards the main()), so it pulls in the encrypt_packet_kem /
    # decrypt_packet_kem references to KEMFactory. Those symbols live in
    # kem_interface.cpp and kem_factory.cpp — link them explicitly here.
    # The factory's PQC backends are gated by #ifdef NOCTURNE_ENABLE_PQC;
    # with ENABLE_PQC=ON they need liboqs, wired up below.
    add_executable(nocturne-fuzzer
        tests/fuzzer_main.cpp
        src/core/side_channel.cpp
        src/core/file_io.cpp
        src/protocol/packet.cpp
        src/protocol/messaging.cpp
        src/security/inline/audit_logger.cpp
        src/security/inline/memory_protection.cpp
        src/security/inline/replay_db.cpp
        src/pqc/kem/kem_interface.cpp
        src/pqc/kem/kem_factory.cpp
        src/pqc/sig/sig_interface.cpp
        src/pqc/sig/sig_factory.cpp
    )
    target_include_directories(nocturne-fuzzer PRIVATE
        ${SODIUM_INCLUDE_DIRS}
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )

    # Link libraries
    target_link_libraries(nocturne-fuzzer ${SODIUM_LIBRARIES})
    if(ENABLE_PQC)
        target_include_directories(nocturne-fuzzer PRIVATE ${LIBOQS_INCLUDE_DIR})
        target_link_libraries(nocturne-fuzzer ${LIBOQS_LIBRARY})
    endif()

    # Use Clang's default stdlib (libstdc++ on Ubuntu/Debian). libFuzzer's
    # runtime is shipped pre-built against libstdc++, so forcing -stdlib=libc++
    # produces undefined references to std::__cxx11::* symbols at link time.
    # If a future need for libc++ arises, both libFuzzer AND our code must be
    # rebuilt against it together.
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        # ASan + UBSan alongside libFuzzer: without them the fuzzer only
        # notices outright crashes, not silent out-of-bounds reads or UB.
        target_compile_options(nocturne-fuzzer PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(nocturne-fuzzer PRIVATE -fsanitize=fuzzer,address,undefined)
    else()
        # GCC doesn't ship libFuzzer; fall back to AddressSanitizer.
        target_compile_options(nocturne-fuzzer PRIVATE -fsanitize=address,undefined)
        target_link_options(nocturne-fuzzer PRIVATE -fsanitize=address,undefined)
        message(WARNING "libFuzzer requires Clang. Using AddressSanitizer with GCC instead.")
    endif()

    message(STATUS "Fuzzer target configured with compiler: ${CMAKE_CXX_COMPILER_ID}")
endif()

# Per-module libFuzzer harnesses (fuzz-<name>, Clang + BUILD_FUZZER) and their
# standalone CTest drivers (fuzz-<name>-driver, BUILD_TESTS).
if(BUILD_FUZZER OR BUILD_TESTS)
    include(tests/fuzz/fuzz_targets.cmake)
endif()

# ============================================================================
# INSTALLATION
# ============================================================================
if(NOT BUILD_FUZZER)
    install(TARGETS nocturne-kx DESTINATION bin)

    # Install PQC headers for library usage
    if(ENABLE_PQC)
        install(DIRECTORY src/pqc/
                DESTINATION include/nocturne/pqc
                FILES_MATCHING PATTERN "*.hpp")
    endif()
endif()

if(BUILD_TESTS)
    if(TARGET nocturne-tests)
        install(TARGETS nocturne-tests DESTINATION bin)
    endif()
    if(ENABLE_PQC AND TARGET pqc-basic-test)
        install(TARGETS pqc-basic-test DESTINATION bin)
    endif()

    # Configure-time dependency versions (NKX-AUD-028): configures this
    # project against fake liboqs/libsodium installs and expects too-old ones
    # to be refused. Parameters go through a generated file so that list
    # values such as CMAKE_PREFIX_PATH reach the script unchanged.
    set(_dep_test_dir "${CMAKE_CURRENT_BINARY_DIR}/dependency-version-test")
    file(WRITE "${_dep_test_dir}/params.cmake"
        "set(NKX_SOURCE_DIR [==[${CMAKE_CURRENT_SOURCE_DIR}]==])\n"
        "set(NKX_WORK_DIR [==[${_dep_test_dir}/work]==])\n"
        "set(NKX_GENERATOR [==[${CMAKE_GENERATOR}]==])\n"
        "set(NKX_MAKE_PROGRAM [==[${CMAKE_MAKE_PROGRAM}]==])\n"
        "set(NKX_C_COMPILER [==[${CMAKE_C_COMPILER}]==])\n"
        "set(NKX_CXX_COMPILER [==[${CMAKE_CXX_COMPILER}]==])\n"
        "set(NKX_TOOLCHAIN_FILE [==[${CMAKE_TOOLCHAIN_FILE}]==])\n"
        "set(NKX_PREFIX_PATH [==[${CMAKE_PREFIX_PATH}]==])\n")
    add_test(NAME dependency-version-test
             COMMAND ${CMAKE_COMMAND} -DNKX_PARAMS=${_dep_test_dir}/params.cmake
                     -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/dependency_versions.cmake)

    # CLI end-to-end tests: drive the real nocturne-kx binary (key
    # generation, encrypt/decrypt, header tampering, signatures, replay DB,
    # demos). Needs a POSIX shell and python3 for byte-level tampering.
    if(TARGET nocturne-kx AND UNIX)
        find_program(NOCTURNE_BASH bash)
        find_package(Python3 COMPONENTS Interpreter QUIET)
        if(NOCTURNE_BASH AND Python3_Interpreter_FOUND)
            if(ENABLE_PQC)
                set(_cli_e2e_pqc_flag --pqc)
            else()
                set(_cli_e2e_pqc_flag "")
            endif()
            add_test(NAME cli-e2e-test
                     COMMAND ${NOCTURNE_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/cli_e2e.sh
                             $<TARGET_FILE:nocturne-kx> ${_cli_e2e_pqc_flag})
        else()
            message(WARNING "bash/python3 not found: cli-e2e-test disabled")
        endif()
    endif()
endif()

# ============================================================================
# BUILD SUMMARY
# ============================================================================
message(STATUS "")
message(STATUS "╔═══════════════════════════════════════════════════════╗")
message(STATUS "║          Nocturne-KX Build Configuration             ║")
message(STATUS "╚═══════════════════════════════════════════════════════╝")
message(STATUS "Version:           ${PROJECT_VERSION}")
message(STATUS "Build Type:        ${CMAKE_BUILD_TYPE}")
message(STATUS "Compiler:          ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "")
message(STATUS "Features:")
message(STATUS "  Post-Quantum:    ${ENABLE_PQC}")
if(ENABLE_PQC)
    message(STATUS "  liboqs:          ${LIBOQS_LIBRARY} (${LIBOQS_VERSION})")
endif()
message(STATUS "  TLS Transport:   ${ENABLE_TLS_TRANSPORT}")
message(STATUS "  Tests:           ${BUILD_TESTS}")
message(STATUS "  Fuzzer:          ${BUILD_FUZZER}")
message(STATUS "  Hardening:       ${ENABLE_HARDENING}")
message(STATUS "  LTO:             ${ENABLE_LTO}")
message(STATUS "  Sanitizers:      ${ENABLE_SANITIZERS}")
message(STATUS "")
message(STATUS "═══════════════════════════════════════════════════════")
