# AFS-KEX on ARM Cortex-M4

This directory contains the performance-optimized implementation of AFS-KEX for ARM Cortex-M4. It supports three parameter sets.

| Parameter set | Source directory | Implementation |
| --- | --- | --- |
| AFS-KEX-C128 | [`crypto_kex/afs-kex-128/m4fspeed`](crypto_kex/afs-kex-128/m4fspeed/) | `m4fspeed` |
| AFS-KEX-C256 | [`crypto_kex/afs-kex-256/m4fspeed`](crypto_kex/afs-kex-256/m4fspeed/) | `m4fspeed` |
| AFS-KEX-C512 | [`crypto_kex/afs-kex-512/m4fspeed`](crypto_kex/afs-kex-512/m4fspeed/) | `m4fspeed` |

The build and test framework consists of `common/`, `mupq/`, `libopencm3/`, `mk/`, `ldscripts/` and the `Makefile`. The [Test_Vectors/](Test_Vectors/) directory contains the fixed known-answer test (KAT) files.

## Test commands

Run the following commands from this directory to test AFS-KEX-C128. The scripts default to the `stm32f4discovery` board and the `/dev/ttyUSB0` serial port. Adjust `--uart` to match your device.

**The Python commands overwrite the board's application firmware via ST-Link.**

```sh
python3 test.py --platform stm32f4discovery --uart /dev/ttyUSB0 afs-kex-128
python3 benchmarks.py --platform stm32f4discovery --uart /dev/ttyUSB0 -i 10 --noprofiling afs-kex-128
python3 kat.py --platform stm32f4discovery --uart /dev/ttyUSB0 afs-kex-128
make clean
```

To select another parameter set, replace `afs-kex-128` with `afs-kex-256` or `afs-kex-512`. Omit the parameter set name to run all three.

`test.py` checks the key exchange. `benchmarks.py` measures cycle counts, stack usage and code size. `kat.py` runs `testvectors_iccs` on the board and compares its complete output with the corresponding KAT file. For C128, the file is [`KAT_KEX_AFS_KEX_C128_SPEED.txt`](Test_Vectors/KAT_KEX_AFS_KEX_C128_SPEED.txt).
