# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#
# Convenience wrapper: build + run the ICCS KAT verifier for THIS
# implementation against the project-level Test_Vectors/ directory.
#
# Examples:
#   make PLATFORM=stm32f4discovery UART=/dev/ttyUSB0   # verify on a physical board
#
# Everything is driven through the top-level pqm4/mupq build via ../../../kat.py.

TOP      := ../../..
SCHEME   := crypto_kex/afs-kex-512/m4fspeed
PLATFORM ?= mps2-an386
UART     ?=
BAUD     ?= 38400

.PHONY: kat clean
kat:
	cd $(TOP) && python3 kat.py -p $(PLATFORM) --baud $(BAUD) $(if $(UART),-u $(UART)) $(SCHEME)

clean:
	$(MAKE) -C $(TOP) PLATFORM=$(PLATFORM) clean
