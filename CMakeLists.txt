cmake_minimum_required(VERSION 3.16)
project(p521_schnorr VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(P521_BUILD_TESTS "Build unit and protocol tests" ON)
option(P521_ENABLE_SANITIZERS "Enable ASan and UBSan on test builds" OFF)
option(P521_BUILD_FUZZERS "Build libFuzzer targets (requires Clang)" OFF)

# Locate OpenSSL libcrypto (try pkg-config first, then CMake FindOpenSSL)
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
    pkg_check_modules(LIBCRYPTO IMPORTED_TARGET libcrypto)
endif()

if(NOT LIBCRYPTO_FOUND)
    find_package(OpenSSL REQUIRED)
    add_library(p521_crypto_dep INTERFACE)
    target_link_libraries(p521_crypto_dep INTERFACE OpenSSL::Crypto)
else()
    add_library(p521_crypto_dep INTERFACE)
    target_link_libraries(p521_crypto_dep INTERFACE PkgConfig::LIBCRYPTO)
endif()

set(P521_SOURCES
    src/backend_openssl.c
    src/scalar.c
    src/hash.c
    src/schnorr.c
    src/tweak.c
    src/musig2.c
    src/frost.c
    src/bip32.c
)

add_library(p521_schnorr STATIC ${P521_SOURCES})
set_target_properties(p521_schnorr PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(p521_schnorr
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)
target_link_libraries(p521_schnorr PRIVATE p521_crypto_dep)

set(P521_WARN_AND_HARDEN_FLAGS
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes
    -Wvla -Wformat=2 -fno-strict-overflow -fstack-protector-strong
)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(p521_schnorr PRIVATE
        ${P521_WARN_AND_HARDEN_FLAGS}
        -Wno-unused-parameter
    )
    if(P521_ENABLE_SANITIZERS)
        target_compile_options(p521_schnorr PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(p521_schnorr PUBLIC -fsanitize=address,undefined)
    endif()
endif()

if(P521_BUILD_TESTS)
    enable_testing()
    find_package(Threads QUIET)

    # Compile internal test objects with P521_INTERNAL_TESTING=1 so shipped
    # libp521_schnorr.a never exports deterministic nonce-gen test hooks.
    add_library(p521_schnorr_test_objs OBJECT ${P521_SOURCES})
    target_include_directories(p521_schnorr_test_objs PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(p521_schnorr_test_objs PRIVATE P521_INTERNAL_TESTING=1)
    target_link_libraries(p521_schnorr_test_objs PRIVATE p521_crypto_dep)

    add_executable(test_p521_schnorr tests/test_all.c $<TARGET_OBJECTS:p521_schnorr_test_objs>)
    target_include_directories(test_p521_schnorr PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_compile_definitions(test_p521_schnorr PRIVATE P521_INTERNAL_TESTING=1)
    target_link_libraries(test_p521_schnorr PRIVATE p521_crypto_dep)
    if(Threads_FOUND)
        target_link_libraries(test_p521_schnorr PRIVATE Threads::Threads)
        target_compile_definitions(test_p521_schnorr PRIVATE P521_HAVE_THREADS=1)
    endif()
    if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(p521_schnorr_test_objs PRIVATE
            ${P521_WARN_AND_HARDEN_FLAGS}
            -Wno-unused-parameter
        )
        target_compile_options(test_p521_schnorr PRIVATE ${P521_WARN_AND_HARDEN_FLAGS})
        if(P521_ENABLE_SANITIZERS)
            target_compile_options(p521_schnorr_test_objs PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_compile_options(test_p521_schnorr PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(test_p521_schnorr PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
    add_test(NAME p521_schnorr_unit COMMAND test_p521_schnorr)
endif()

if(P521_BUILD_FUZZERS)
    add_executable(fuzz_p521_verify tests/fuzz_verify.c ${P521_SOURCES})
    target_include_directories(fuzz_p521_verify PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(fuzz_p521_verify PRIVATE p521_crypto_dep)
    target_compile_options(fuzz_p521_verify PRIVATE
        ${P521_WARN_AND_HARDEN_FLAGS}
        -Wno-unused-parameter
        -fsanitize=fuzzer
        -fno-omit-frame-pointer
    )
    target_link_options(fuzz_p521_verify PRIVATE -fsanitize=fuzzer)
    if(P521_ENABLE_SANITIZERS)
        target_compile_options(fuzz_p521_verify PRIVATE -fsanitize=address,undefined)
        target_link_options(fuzz_p521_verify PRIVATE -fsanitize=address,undefined)
    endif()
endif()
