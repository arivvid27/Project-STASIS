# Builds the Stasis kernel probes and their loader. Needs: clang, libbpf-dev, libelf-dev, zlib1g-dev.
# stasis-hard.bpf.o (hooks on kernel security functions, see docs/ebpf.md) needs only the same tools.
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/; s/ppc64le/powerpc/')
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null)
BUILD ?= build
BPFFLAGS = -O2 -g -target bpf -D__BPF__ -D__TARGET_ARCH_$(ARCH) $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -Wall -Werror

all: $(BUILD)/stasis.bpf.o $(BUILD)/stasis-hard.bpf.o $(BUILD)/stasis-policy.bpf.o $(BUILD)/stasis-ebpf

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/stasis.bpf.o: stasis.bpf.c stasis_event.h stasis_loss.h | $(BUILD)
	clang $(BPFFLAGS) -c $< -o $@

$(BUILD)/stasis-hard.bpf.o: stasis-hard.bpf.c stasis_event.h stasis_loss.h vmlinux_min.h | $(BUILD)
	clang $(BPFFLAGS) -c $< -o $@

$(BUILD)/stasis-policy.bpf.o: stasis-policy.bpf.c stasis_event.h stasis_policy.h vmlinux_min.h | $(BUILD)
	clang $(BPFFLAGS) -c $< -o $@

$(BUILD)/stasis-ebpf: stasis-ebpf.c stasis_event.h stasis_policy.h | $(BUILD)
	gcc -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -o $@ $< -pthread -lbpf -lelf -lz

clean:
	rm -rf $(BUILD)

.PHONY: all clean
