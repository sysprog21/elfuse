# EL1 kernel shim assembly pipeline
#
# shim.S -> shim.o -> shim.bin -> shim_blob.h (C byte array)

$(BUILD_DIR)/shim.o: src/core/shim.S | $(BUILD_DIR)
	@echo "  AS      $<"
	$(Q)$(SHIM_AS) $(SHIM_ASFLAGS) -o $@ $<

$(BUILD_DIR)/shim.bin: $(BUILD_DIR)/shim.o
	@echo "  OBJCOPY $@"
# Some objcopy implementations preserve the Mach-O container with -O binary.
# Extract the instructions and check for other file-backed shim data.
	$(Q)set -e; \
	tmp="$@.$$$$.tmp"; \
	trap 'rm -f "$$tmp"' 0; \
	trap 'exit 1' HUP INT TERM; \
	has_macho_header() { \
	    case "$$(od -An -N4 -tx1 "$$tmp" | tr -d '[:space:]')" in \
	        cffaedfe|cefaedfe|feedface|feedfacf|cafebabe|bebafeca|cafebabf|bfbafeca) return 0 ;; \
	        *) return 1 ;; \
	    esac; \
	}; \
	$(OBJCOPY) -O binary "$<" "$$tmp"; \
	if has_macho_header; then \
	    if ! $(OBJCOPY) --dump-section="__TEXT,__text=$$tmp" "$<" /dev/null || has_macho_header; then \
	        echo "ERROR: $(OBJCOPY) cannot extract raw code from a Mach-O object." >&2; \
	        echo "       Install GNU binutils (brew install binutils) or set" >&2; \
	        echo "       OBJCOPY=/opt/homebrew/opt/binutils/bin/objcopy." >&2; exit 1; \
	    fi; \
	    headers=$$(LC_ALL=C xcrun otool -lv "$<"); \
	    if ! text_size=$$(printf '%s\n' "$$headers" | awk ' \
	        $$1 == "sectname" { name = $$2 } \
	        $$1 == "segname" { segment = $$2 } \
	        $$1 == "size" { size = $$2 } \
	        $$1 == "type" { zerofill = ($$2 ~ /ZEROFILL$$/) } \
	        $$1 == "attributes" && !zerofill && segment != "__DWARF" && $$0 !~ /[[:space:]]DEBUG([[:space:]]|$$)/ { \
	            if (segment == "__TEXT" && name == "__text") text = size; \
	            else if (size !~ /^0x0+$$/) extra = 1; \
	        } \
	        END { if (extra) exit 1; print text }'); then \
	        echo "ERROR: dumping __TEXT,__text from $< omits other shim data." >&2; exit 1; \
	    fi; \
	    bytes=$$(wc -c < "$$tmp"); \
	    if [ -z "$$text_size" ] || [ "$$bytes" -ne "$$((text_size))" ]; then \
	        echo "ERROR: extracted $$bytes shim bytes, __TEXT,__text size is $$text_size in $<." >&2; exit 1; \
	    fi; \
	fi; \
	if [ ! -s "$$tmp" ]; then \
	    echo "ERROR: $(OBJCOPY) produced an empty shim." >&2; exit 1; \
	fi; \
	mv -f "$$tmp" "$@"

$(BUILD_DIR)/shim_blob.h: $(BUILD_DIR)/shim.bin
	@echo "  GEN     $@"
	$(Q)tmp="$@.$$$$.tmp"; \
	xxd -i $< | \
		sed -e 's/unsigned char .*\[\]/static const unsigned char shim_bin[]/' \
		    -e 's/unsigned int .*_len/static const unsigned int shim_bin_len/' > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null || mv "$$tmp" "$@"; \
	rm -f "$$tmp"

# Version header -- regenerates when HEAD or index changes.
# cmp trick avoids unnecessary rebuilds when version string is unchanged.
VERSION_DEPS := $(wildcard .git/HEAD .git/index) mk/config.mk
$(BUILD_DIR)/version.h: $(VERSION_DEPS) | $(BUILD_DIR)
	$(Q)mkdir -p $(dir $@)
	$(Q)tmp="$@.$$$$.tmp"; \
	printf '#define ELFUSE_VERSION "%s"\n' "$(VERSION)" > "$$tmp"; \
	cmp -s "$$tmp" "$@" 2>/dev/null || mv "$$tmp" "$@"; \
	rm -f "$$tmp"
