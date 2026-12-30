# AFS-KEX on ARM Cortex-M4

Each directory is a standalone project with the ICCS four-pass API, the three parameter sets, the platform code and the fixed test vectors.

| Project | Source under `crypto_kex/afs-kex-{128,256,512}/` | Implementation |
| --- | --- | --- |
| [ARM-reference](ARM-reference/README.md) | `ref/` | Portable C on Cortex-M4 |
| [ARM-performance-optimized](ARM-performance-optimized/README.md) | `m4fspeed/` | Cortex-M4 assembly, cached products and optimized SM3 |
| [ARM-resource-optimized](ARM-resource-optimized/README.md) | `m4fstack/` | Row-wise matrix operations and reusable polynomial buffers |

## Build and test

Install GNU Make, the Arm bare-metal GCC toolchain with newlib and Binutils, and Python 3. For simulation install `qemu-system-arm`. Run the following from this directory, substituting any project above.

```sh
cd ARM-performance-optimized
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements.txt
make -j4 PLATFORM=mps2-an386
python3 test.py -p mps2-an386
python3 kat.py -p mps2-an386
```

Append a scheme such as `afs-kex-256` to select one parameter set. Each scheme runs 30 functional checks and 10 ICCS records. The checks cover two sessions per key pair, invalid inputs, tampered messages, state erasure, one-time key export and buffer boundaries. The KAT compares both long-term key pairs, intermediate states, all four messages and the final secret with the fixed files in `Test_Vectors/`. Packaged copies match the repository's [reference vectors](../../Test_Vector/) byte for byte. The simulator uses a deterministic test RNG.

## STM32F4DISCOVERY

Use ST-Link with `st-flash` and connect USART2 TX (PA2) to a 3.3 V USB serial adapter and a common ground. The Python board commands **overwrite the application firmware**. Adjust the UART path as needed. The default is 38400 baud, 8N1. The optional higher rate speeds up long KAT transfers.

```sh
make clean
make -j4 PLATFORM=stm32f4discovery
python3 test.py -p stm32f4discovery -u /dev/ttyUSB0
python3 kat.py -p stm32f4discovery -u /dev/ttyUSB0 --baud 460800
python3 benchmarks.py -p stm32f4discovery -u /dev/ttyUSB0 -i 10 --noprofiling
python3 convert_benchmarks.py csv
```

The converter reads all samples in `benchmarks/`. Keep separate directories for different platforms and build options. `make clean` preserves the measurements.

## Measured results

All nine combinations passed the ICCS vectors and functional checks on STM32F4DISCOVERY and QEMU. The figures below come from the board with Arm GCC 13.2.1, `-O3` and no LTO. Cycles are the mean over 10 runs of all four passes and both exports at 24 MHz, excluding long-term key generation and UART traffic. Peak stack is the largest observed value across all eight calls in 10 runs at 168 MHz, in bytes. Static buffers and heap allocations are separate.

| Set | Ref cycles | Speed cycles | Stack cycles | Ref peak (B) | Speed peak (B) | Stack peak (B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| C128 | 13,150,697 | 6,040,078 | 6,149,097 | 18,068 | 18,568 | 6,688 |
| C256 | 29,501,957 | 12,360,101 | 13,184,932 | 37,764 | 39,272 | 9,660 |
| C512 | 91,917,194 | 24,004,681 | 25,759,000 | 73,700 | 77,220 | 17,900 |

After benchmarking, run `python3 convert_benchmarks.py csv > measurements.csv` in each project directory to export per-stage cycle counts, peak stack usage and static library sizes.

## Buffer sizes and session lifetime

All values are in bytes. Allocate the full state capacity for each party, with an initial active length of zero. The API returns 0 for passes 1–3 and 1 on successful completion of pass 4. Pass M4 to A and M3 to B for key export. Export consumes the session. Before starting a fresh session, reset the active length to zero. Clear any abandoned session buffer.

| Set | Public key | Private key | State per party | M1 | M2 | M3 | M4 | Secret |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| C128 | 784 | 1,585 | 817 | 784 | 1,552 | 784 | 16 | 16 |
| C256 | 1,568 | 3,169 | 1,633 | 1,568 | 3,008 | 1,472 | 32 | 32 |
| C512 | 3,136 | 6,337 | 3,265 | 3,136 | 6,080 | 3,008 | 64 | 64 |
