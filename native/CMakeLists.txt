cmake_minimum_required(VERSION 3.22)
project(KAALCLAMAV VERSION 2.3.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(KAAL_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")

option(ENABLE_CLAMAV "Link optional libclamav signature backend (OFF = standalone C17 EDR)" ON)
option(KAAL_ENABLE_EBPF "Build optional Linux eBPF CO-RE probe" ON)
option(KAAL_ENABLE_YARA "Use system libyara if available (else built-in KaalYara-Compat)" ON)
option(KAAL_ENABLE_UI "Build decoupled Qt6 desktop UI" ON)
option(KAAL_ENABLE_RUST "Build and link Rust C-ABI ports via rust/kaal-rust-core" ON)
option(KAAL_SANITIZE "Enable ASan + UBSan" OFF)

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(CURL REQUIRED)

if(ENABLE_CLAMAV)
    pkg_check_modules(CLAMAV IMPORTED_TARGET libclamav)
endif()

if(UNIX AND NOT APPLE)
    pkg_check_modules(SYSTEMD IMPORTED_TARGET libsystemd)
    pkg_check_modules(LIBINPUT IMPORTED_TARGET libinput)
    pkg_check_modules(LIBUDEV IMPORTED_TARGET libudev)
    pkg_check_modules(LIBBPF IMPORTED_TARGET libbpf)
    pkg_check_modules(LIBALPM IMPORTED_TARGET libalpm)
    pkg_check_modules(LIBARCHIVE IMPORTED_TARGET libarchive)
endif()

if(KAAL_ENABLE_YARA)
    pkg_check_modules(YARA IMPORTED_TARGET yara)
endif()

# Hardened C flags
if(NOT MSVC)
    add_compile_options(
        $<$<COMPILE_LANGUAGE:C>:-Wall>
        $<$<COMPILE_LANGUAGE:C>:-Wextra>
        $<$<COMPILE_LANGUAGE:C>:-Wpedantic>
        $<$<COMPILE_LANGUAGE:C>:-Wformat=2>
        $<$<COMPILE_LANGUAGE:C>:-Wshadow>
        $<$<COMPILE_LANGUAGE:C>:-Wstrict-prototypes>
        -fstack-protector-strong
        -fPIE
    )
    if(NOT APPLE)
        add_link_options(-pie -Wl,-z,relro,-z,now)
    endif()
endif()

if(KAAL_SANITIZE AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g)
    add_link_options(-fsanitize=address,undefined)
endif()

set(KAAL_CORE_SOURCES
    src/algorithms.c
    src/antivirus.c
    src/integrity.c
    src/json_lite.c
    src/mcp_guard.c
    src/quarantine.c
    src/tbw.c
    src/util.c
    src/rules/behavior_engine.c
    src/rules/ioc_feed.c
    src/rules/ransomware_guard.c
    src/rules/yara_engine.c
    src/net/c2_detector.c
    src/net/firewall_builder.c
    src/net/ids_sniffer.c
    src/updater/updater_core.c
    src/apps/apps_scan.c
)

if(WIN32)
    list(APPEND KAAL_CORE_SOURCES
        src/platform/windows/platform_win32.c
        src/ipc/ipc_win32.c
    )
elseif(APPLE)
    list(APPEND KAAL_CORE_SOURCES
        src/platform/macos/platform_macos.c
        src/ipc/ipc_posix.c
    )
else()
    list(APPEND KAAL_CORE_SOURCES
        src/audit.c
        src/platform/linux/platform_linux.c
        src/platform/linux/fs_watch_linux.c
        src/platform/linux/ebpf_monitor_linux.c
        src/ipc/ipc_posix.c
    )
    if(SYSTEMD_FOUND)
        list(APPEND KAAL_CORE_SOURCES src/journal.c)
    endif()
    if(SYSTEMD_FOUND AND LIBINPUT_FOUND AND LIBUDEV_FOUND)
        list(APPEND KAAL_CORE_SOURCES src/input.c)
    endif()
endif()

add_library(kaal_core STATIC ${KAAL_CORE_SOURCES})
target_include_directories(kaal_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_definitions(kaal_core PUBLIC _GNU_SOURCE _FORTIFY_SOURCE=3)
target_link_libraries(kaal_core PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
    CURL::libcurl
    Threads::Threads
    $<$<NOT:$<BOOL:${MSVC}>>:m>
)
if(ENABLE_CLAMAV AND CLAMAV_FOUND)
    target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_CLAMAV=1)
    target_link_libraries(kaal_core PUBLIC PkgConfig::CLAMAV)
else()
    message(STATUS "Building KAALCLAMAV in standalone C17 mode (libclamav disabled/absent)")
endif()

if(APPLE)
    target_link_libraries(kaal_core PUBLIC "-framework CoreServices")
endif()

if(UNIX AND NOT APPLE)
    if(SYSTEMD_FOUND)
        target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_SYSTEMD=1)
        target_link_libraries(kaal_core PUBLIC PkgConfig::SYSTEMD)
    endif()
    if(LIBINPUT_FOUND)
        target_link_libraries(kaal_core PUBLIC PkgConfig::LIBINPUT)
    endif()
    if(LIBUDEV_FOUND)
        target_link_libraries(kaal_core PUBLIC PkgConfig::LIBUDEV)
    endif()
    if(SYSTEMD_FOUND AND LIBINPUT_FOUND AND LIBUDEV_FOUND)
        target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_LIBINPUT=1)
    endif()
    if(KAAL_ENABLE_EBPF AND LIBBPF_FOUND)
        target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_LIBBPF=1)
        target_link_libraries(kaal_core PUBLIC PkgConfig::LIBBPF)
    endif()
    if(LIBALPM_FOUND)
        target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_LIBALPM=1)
        target_link_libraries(kaal_core PUBLIC PkgConfig::LIBALPM)
    endif()
endif()

if(YARA_FOUND)
    target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_YARA=1)
    target_link_libraries(kaal_core PUBLIC PkgConfig::YARA)
endif()

find_program(CARGO_BIN cargo)
if(KAAL_ENABLE_RUST AND CARGO_BIN AND EXISTS "${KAAL_REPO_ROOT}/rust/kaal-rust-core/Cargo.toml")
    set(KAAL_RUST_MANIFEST "${KAAL_REPO_ROOT}/rust/kaal-rust-core/Cargo.toml")
    if(MSVC)
        set(KAAL_RUST_STATICLIB "${KAAL_REPO_ROOT}/rust/kaal-rust-core/target/release/kaal_rust_core.lib")
    else()
        set(KAAL_RUST_STATICLIB "${KAAL_REPO_ROOT}/rust/kaal-rust-core/target/release/libkaal_rust_core.a")
    endif()
    add_custom_command(
        OUTPUT "${KAAL_RUST_STATICLIB}"
        COMMAND "${CARGO_BIN}" build --release --manifest-path "${KAAL_RUST_MANIFEST}"
        DEPENDS
            "${KAAL_REPO_ROOT}/rust/kaal-rust-core/Cargo.toml"
            "${KAAL_REPO_ROOT}/rust/kaal-rust-core/src/lib.rs"
            "${KAAL_REPO_ROOT}/rust/algorithms-rs/src/port.rs"
            "${KAAL_REPO_ROOT}/rust/algorithms-rs/src/lib.rs"
            "${KAAL_REPO_ROOT}/rust/ransomware-guard-rs/src/port.rs"
            "${KAAL_REPO_ROOT}/rust/ransomware-guard-rs/src/lib.rs"
            "${KAAL_REPO_ROOT}/rust/firewall-builder-rs/src/port.rs"
            "${KAAL_REPO_ROOT}/rust/firewall-builder-rs/src/lib.rs"
            "${KAAL_REPO_ROOT}/rust/behavior-engine-rs/src/port.rs"
            "${KAAL_REPO_ROOT}/rust/behavior-engine-rs/src/lib.rs"
        WORKING_DIRECTORY "${KAAL_REPO_ROOT}"
        COMMENT "Building verified Rust C-ABI static library libkaal_rust_core"
    )
    add_custom_target(kaal_rust_bridge ALL DEPENDS "${KAAL_RUST_STATICLIB}")
    add_dependencies(kaal_core kaal_rust_bridge)
    target_compile_definitions(kaal_core PUBLIC KAAL_HAVE_RUST_BRIDGE=1)
    target_link_libraries(kaal_core PUBLIC "${KAAL_RUST_STATICLIB}")
    if(WIN32)
        target_link_libraries(kaal_core PUBLIC ws2_32 userenv bcrypt ntdll)
    elseif(NOT APPLE)
        target_link_libraries(kaal_core PUBLIC m ${CMAKE_DL_LIBS} Threads::Threads)
    else()
        target_link_libraries(kaal_core PUBLIC m Threads::Threads)
    endif()
    message(STATUS "KAALCLAMAV Rust C-ABI bridge enabled (${KAAL_RUST_STATICLIB})")
else()
    message(STATUS "Building KAALCLAMAV without Rust bridge (cargo absent or KAAL_ENABLE_RUST=OFF)")
endif()

# Main CLI / Daemon binary
add_executable(kaalclamav src/main.c)
set_target_properties(kaalclamav PROPERTIES OUTPUT_NAME kaal-security-agent)
target_link_libraries(kaalclamav PRIVATE kaal_core)

# Standalone updater daemon
add_executable(kaal-updater src/updater/updater_main.c)
target_link_libraries(kaal-updater PRIVATE kaal_core)

# Optional Arch Linux package-check helper
if(LIBALPM_FOUND AND LIBARCHIVE_FOUND)
    add_executable(kaalclam-package-check "${KAAL_REPO_ROOT}/tools/package-check.c")
    target_link_libraries(kaalclam-package-check PRIVATE kaal_core PkgConfig::LIBALPM PkgConfig::LIBARCHIVE)
endif()

# Optional eBPF CO-RE bytecode compilation with clang
find_program(CLANG_BPF_BIN clang)
if(UNIX AND NOT APPLE AND KAAL_ENABLE_EBPF AND CLANG_BPF_BIN AND LIBBPF_FOUND)
    set(KAAL_BPF_FLAGS -O2 -g -target bpf)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
        list(APPEND KAAL_BPF_FLAGS -D__TARGET_ARCH_arm64)
    else()
        list(APPEND KAAL_BPF_FLAGS -D__TARGET_ARCH_x86)
    endif()
    if(CMAKE_LIBRARY_ARCHITECTURE AND EXISTS "/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
        list(APPEND KAAL_BPF_FLAGS "-I/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
    elseif(EXISTS "/usr/include/x86_64-linux-gnu")
        list(APPEND KAAL_BPF_FLAGS "-I/usr/include/x86_64-linux-gnu")
    elseif(EXISTS "/usr/include/aarch64-linux-gnu")
        list(APPEND KAAL_BPF_FLAGS "-I/usr/include/aarch64-linux-gnu")
    endif()
    add_custom_command(
        OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/kaal_trace.bpf.o
        COMMAND ${CLANG_BPF_BIN} ${KAAL_BPF_FLAGS}
                -c ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf/kaal_trace.bpf.c
                -o ${CMAKE_CURRENT_BINARY_DIR}/kaal_trace.bpf.o
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/bpf/kaal_trace.bpf.c
        COMMENT "Compiling CO-RE eBPF probe kaal_trace.bpf.o"
    )
    add_custom_target(kaal_ebpf ALL DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/kaal_trace.bpf.o)
endif()

# Unit tests
enable_testing()
add_executable(test_kaalclam "${KAAL_REPO_ROOT}/tests/test_kaalclam.c")
target_link_libraries(test_kaalclam PRIVATE kaal_core)
add_test(NAME kaal_unit_tests COMMAND test_kaalclam)
add_executable(test_mcp_guard "${KAAL_REPO_ROOT}/tests/test_mcp_guard.c")
target_link_libraries(test_mcp_guard PRIVATE kaal_core)
add_test(NAME kaal_mcp_guard_tests COMMAND test_mcp_guard)
add_executable(test_ids_sniffer "${KAAL_REPO_ROOT}/tests/test_ids_sniffer.c")
target_link_libraries(test_ids_sniffer PRIVATE kaal_core)
add_test(NAME kaal_ids_boundary_tests COMMAND test_ids_sniffer)
add_test(NAME kaal_cli_help COMMAND kaalclamav --help)
add_test(NAME kaal_cli_selftest COMMAND kaalclamav --self-test)

# Decoupled Qt6 Desktop UI
if(KAAL_ENABLE_UI)
    find_package(Qt6 COMPONENTS Widgets Network QUIET)
    if(Qt6_FOUND)
        add_subdirectory("${KAAL_REPO_ROOT}/ui" "${CMAKE_CURRENT_BINARY_DIR}/ui")
    else()
        message(STATUS "Qt6 Widgets/Network not found; skipping kaal-shani-ui")
    endif()
endif()

# Install rules
include(GNUInstallDirs)
install(TARGETS kaalclamav kaal-updater RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY rules/ DESTINATION ${CMAKE_INSTALL_DATADIR}/kaalclamav/rules)
if(UNIX AND NOT APPLE)
    install(FILES "${KAAL_REPO_ROOT}/packaging/appimage/kaal-security-agent.desktop"
            DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES "${KAAL_REPO_ROOT}/docs/kaalclamav-logo.png"
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/256x256/apps
            RENAME kaal-security-agent.png)
endif()
if(UNIX)
    install(CODE "execute_process(COMMAND ${CMAKE_COMMAND} -E create_symlink kaal-security-agent \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/kaal\")")
endif()

# CPack configuration
set(CPACK_PACKAGE_NAME "kaalclamav")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_VENDOR "KAALCLAMAV Project")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Cross-platform C17 antivirus, eBPF/kernel monitor, and agentic threat suite")
set(CPACK_PACKAGE_CONTACT "security@kaalclamav.org")
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
set(CPACK_RPM_PACKAGE_LICENSE "GPLv2+")
include(CPack)
