# KAALCLAMAV Makefile wrapper (delegates cross-platform / Qt6 / eBPF builds to CMake)
CMAKE ?= cmake
BUILD_DIR ?= build
JOBS ?= $(shell nproc 2>/dev/null || echo 4)

.PHONY: all check sanitize package-check clean install dist

all: $(BUILD_DIR)/CMakeCache.txt
	$(CMAKE) --build $(BUILD_DIR) -j$(JOBS)
	@ln -sf $(BUILD_DIR)/kaal-security-agent kaal-security-agent
	@ln -sf $(BUILD_DIR)/kaal-security-agent kaal

$(BUILD_DIR)/CMakeCache.txt: native/CMakeLists.txt ui/CMakeLists.txt
	$(CMAKE) -S native -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=RelWithDebInfo

check: all
	cargo test --workspace
	ctest --test-dir $(BUILD_DIR) --output-on-failure

ASAN_RUN_OPTIONS ?= detect_leaks=0:halt_on_error=1
sanitize:
	$(CMAKE) -S native -B $(BUILD_DIR)-asan -DKAAL_SANITIZE=ON -DKAAL_ENABLE_UI=OFF -DCMAKE_BUILD_TYPE=Debug
	$(CMAKE) --build $(BUILD_DIR)-asan -j$(JOBS)
	ASAN_OPTIONS=$(ASAN_RUN_OPTIONS) UBSAN_OPTIONS=halt_on_error=1 ctest --test-dir $(BUILD_DIR)-asan --output-on-failure

package-check: all

install: all
	$(CMAKE) --install $(BUILD_DIR)

dist:
	git archive --format=tar.gz --prefix=KAAL-SHANI-Security-2.3.0/ -o KAAL-SHANI-Security-2.3.0-source.tar.gz HEAD

clean:
	rm -rf $(BUILD_DIR) $(BUILD_DIR)-asan kaal-security-agent kaal KaalClam kaalclamav
