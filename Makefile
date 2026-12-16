.PHONY: all test c-sdk iso qemu audit clean

CARGO ?= cargo
NASM  ?= nasm
LD    ?= ld
CC    ?= gcc
QEMU  ?= qemu-system-x86_64

all: test c-sdk qemu audit

test:
	RUSTFLAGS="-D warnings" $(CARGO) test --workspace -- --nocapture

c-sdk:
	mkdir -p build
	$(CC) -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
		-I c_sdk/include c_sdk/tests/test_c_shim.c -o build/test_c_shim
	./build/test_c_shim

iso:
	mkdir -p build/isofiles/boot/grub
	$(NASM) -f elf64 crates/oxnb-kernel/arch/x86_64/boot.asm -o build/boot.o
	RUSTFLAGS="-C relocation-model=static -D warnings" \
		$(CARGO) build --manifest-path crates/oxnb-kernel/Cargo.toml \
		--release --target x86_64-unknown-none
	$(LD) -n -T crates/oxnb-kernel/arch/x86_64/linker.ld \
		-o build/oxnb-kernel.elf \
		build/boot.o \
		crates/oxnb-kernel/target/x86_64-unknown-none/release/liboxnb_kernel.a
	cp build/oxnb-kernel.elf build/isofiles/boot/oxnb-kernel.elf
	printf 'set timeout=0\nset default=0\nmenuentry "0xNB-OS v1.0.0" {\n    multiboot2 /boot/oxnb-kernel.elf\n    boot\n}\n' > build/isofiles/boot/grub/grub.cfg
	grub-mkrescue -o build/0xnb-os.iso build/isofiles 2>/dev/null

qemu: iso
	@set +e; \
	timeout 20s $(QEMU) \
		-cdrom build/0xnb-os.iso \
		-m 256M \
		-serial stdio \
		-display none \
		-device isa-debug-exit,iobase=0xf4,iosize=0x04 \
		-no-reboot; \
	RC=$$?; \
	echo "QEMU Exit Code: $$RC (Expected: 33)"; \
	test "$$RC" -eq 33

audit:
	@grep -q '#!\[forbid(unsafe_code)\]' crates/oxnb-proto/src/lib.rs
	@grep -q '#!\[forbid(unsafe_code)\]' crates/oxnb-os/src/lib.rs
	@grep -q '#!\[forbid(unsafe_code)\]' crates/oxnb-dst/src/lib.rs
	@readelf -l build/oxnb-kernel.elf | grep -q 'RWE' && exit 1 || echo "[PASS] Strict W^X ELF64 + #![forbid(unsafe_code)] Audit OK"

clean:
	rm -rf build target crates/oxnb-kernel/target
