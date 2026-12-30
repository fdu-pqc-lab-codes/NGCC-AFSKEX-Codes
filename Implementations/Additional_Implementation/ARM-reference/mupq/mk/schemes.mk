# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
# Each bundle contains one implementation of each AFS-KEX parameter set.
KEX_SCHEMES := $(if $(IMPLEMENTATION_PATH),$(IMPLEMENTATION_PATH),$(wildcard crypto_kex/afs-kex-*/*))
KEX_SCHEMES := $(filter-out $(EXCLUDED_SCHEMES),$(KEX_SCHEMES))

# These are small macros to be called with the $(call) mechanism of make
# Derives a name for a scheme from its path.
implname = $(subst /,_,$(1))
# Derives a name for the implementation from its path.
schemename = $(word $(words $(subst /, ,$(1))),head $(subst /, ,$(1)))
# Derives the list of source files from a path.
schemesrc = $(wildcard $(1)/*.c) $(wildcard $(1)/*.s) $(wildcard $(1)/*.S)
# The ICCS KEX interface uses unprefixed names.
namespace =

# Track header changes in the all-in-one build as well as in the library.
schemeheaders = $(wildcard $(1)/*.h $(1)/*.i mupq/crypto_kex/*.h mupq/common/*.h)

# The default compilation rule.
define compiletest
	@echo "  CC      $@"
	$(Q)[ -d $(@D) ] || mkdir -p $(@D)
	$(Q)$(CC) $(filter-out --specs=%,$(CFLAGS)) $(LDFLAGS) -o $@ $(if $(AIO),$(filter %.c %.S %.s,$^),$<) -Wl,--start-group $(LDLIBS) -Wl,--end-group
endef

define hostcompiletest
	@echo "  HOST-LD $@"
	$(Q)[ -d $(@D) ] || mkdir -p $(@D)
	$(Q)$(HOST_CC) $(filter-out --specs=%,$(HOST_CFLAGS)) $(HOST_LDFLAGS) -o $@ $(filter %.c,$^) $(HOST_LDLIBS)
endef

HOST_IMPLEMENTATIONS = %_clean %_ref %_opt %opt-ct

.SECONDEXPANSION:

# This template defines all the targets for a scheme: a library file containing
# all the compiled objects, and an elf file for each test.
define schemelib
$(call objs,$(call schemesrc,$(1))): $(call schemeheaders,$(1))
obj/lib$(2).a: $(call objs,$(call schemesrc,$(1)))
libs: obj/lib$(2).a
elf/$(2)_%.elf: CPPFLAGS+=-I$(1)
elf/$(2)_%.elf: MUPQ_NAMESPACE=$(call namespace,$(2),$(3))
elf/$(2)_%.elf: PROFILE_FUNCTIONS=$$(filter %_profiling.elf,$$@)
elf/$(2)_%.elf: NO_RANDOMBYTES=$$(filter %_testvectors.elf,$$@)


# The {test,stack,speed,...}.c file is compiled directly into the elf file,
# since the code depends on the preprocessor definitions in the api.h file of
# the scheme.

ifeq ($(AIO),1)
# Compile all sources in one.
elf/$(2)_%.elf: mupq/crypto_$(3)/%.c $$$$(LINKDEPS) $(call schemesrc,$(1)) $(call schemeheaders,$(1)) $$(CONFIG)
	$$(compiletest)
# Library target doesn't inherit these flags in AIO mode
obj/lib$(2).a: CPPFLAGS+=-I$(1)
obj/lib$(2).a: MUPQ_NAMESPACE=$(call namespace,$(2),$(3))
else
# Compile just the test and link against the library.
elf/$(2)_%.elf: LDLIBS+=-l$(2)
elf/$(2)_%.elf: mupq/crypto_$(3)/%.c obj/lib$(2).a $$$$(LINKDEPS) $(call schemeheaders,$(1)) $$(CONFIG)
	$$(compiletest)
endif

# Add the elf,bin and hex files to the tests target.
tests: elf/$(2)_test.elf elf/$(2)_speed.elf elf/$(2)_profiling.elf elf/$(2)_stack.elf elf/$(2)_testvectors.elf elf/$(2)_testvectors_iccs.elf
tests-bin: bin/$(2)_test.bin bin/$(2)_speed.bin bin/$(2)_profiling.bin bin/$(2)_stack.bin bin/$(2)_testvectors.bin bin/$(2)_testvectors_iccs.bin
tests-hex: bin/$(2)_test.hex bin/$(2)_speed.hex bin/$(2)_profiling.hex bin/$(2)_stack.hex bin/$(2)_testvectors.hex bin/$(2)_testvectors_iccs.hex

$(call schemename,$(1)): elf/$(2)_test.elf elf/$(2)_speed.elf elf/$(2)_profiling.elf elf/$(2)_stack.elf elf/$(2)_testvectors.elf elf/$(2)_testvectors_iccs.elf
$(call schemename,$(1))-bin: bin/$(2)_test.bin bin/$(2)_speed.bin bin/$(2)_profiling.bin bin/$(2)_stack.bin bin/$(2)_testvectors.bin bin/$(2)_testvectors_iccs.bin
$(call schemename,$(1))-hex: bin/$(2)_test.hex bin/$(2)_speed.hex bin/$(2)_profiling.hex bin/$(2)_stack.hex bin/$(2)_testvectors.hex bin/$(2)_testvectors_iccs.hex

ifneq ($(filter $(HOST_IMPLEMENTATIONS),$(2)),)
bin-host/$(2)_testvectors: HOST_CPPFLAGS+=-I$(1)
bin-host/$(2)_testvectors: MUPQ_NAMESPACE=$(call namespace,$(2),$(3))
bin-host/$(2)_testvectors: mupq/crypto_$(3)/testvectors-host.c $(call schemesrc,$(1)) $(call schemeheaders,$(1)) $$(HOST_LIBDEPS) $$(CONFIG)
	$$(hostcompiletest)
testvectors: bin-host/$(2)_testvectors

# Optional host-side ICCS generator. kat.py reads the fixed files in Test_Vectors/.
bin-host/$(2)_testvectors_iccs: HOST_CPPFLAGS+=-I$(1)
bin-host/$(2)_testvectors_iccs: MUPQ_NAMESPACE=$(call namespace,$(2),$(3))
bin-host/$(2)_testvectors_iccs: mupq/crypto_$(3)/testvectors_iccs-host.c $(call schemesrc,$(1)) $(call schemeheaders,$(1)) $$(HOST_LIBDEPS) $$(CONFIG)
	$$(hostcompiletest)
endif

# For each scheme a Makefile with special scheme-specific options can be placed
# under <schemefolder>/config.mk and mk/<implname>.mk. If such a file does not
# exist, nothing will happen. The former is meant for platform-independent
# scheme options, the latter for platform specific options.
-include $(1)/config.mk
-include mk/$(2).mk
endef

.PHONY: tests tests-bin tests-hex

# The four-pass test drivers use the ICCS kex_* functions and api.h sizes.
$(foreach scheme,$(KEX_SCHEMES), \
	$(eval $(call schemelib,$(scheme),$(call implname,$(scheme)),kex)))

# If the platform can be executed with QEMU, we also define a
# run-{speed,stack,profiling}-tests target.
ifeq ($(ENABLE_QEMU_TESTS),1)

benchmarks/stack/%/frommake:
	@echo "  RUN     $<"
	$(Q)[ -d $(@D) ] || mkdir -p $(@D); \
	$(SIZE) $< > $@; \
	$(QEMU) $(QEMUFLAGS) -kernel $< >> $@ < /dev/null

benchmarks/%/frommake:
	@echo "  RUN     $<"
	$(Q)[ -d $(@D) ] || mkdir -p $(@D); \
	$(QEMU) $(QEMUFLAGS) -kernel $< > $@ < /dev/null

define runtest
benchmarks/$(4)/$(1)/frommake: elf/$(2)_$(4).elf
run-$(4)-tests: benchmarks/$(4)/$(1)/frommake
run-$(3)-$(4)-tests: benchmarks/$(4)/$(1)/frommake
endef

$(foreach test,speed stack profiling, \
	$(foreach scheme,$(KEX_SCHEMES), \
		$(eval $(call runtest,$(scheme),$(call implname,$(scheme)),$(call schemename,$(scheme)),$(test)))))

endif
