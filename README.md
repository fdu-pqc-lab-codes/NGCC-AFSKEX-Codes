# AFS-KEX

AFS-KEX implements the pMAKE-BW key exchange (KEX) protocol. 
This repository provides reference implementations for the C128, C256, and C512 parameter sets.

## Directory structure

```text
AFS-KEX/
├── Implementations/
│   ├── README                          # Overview of the implementations
│   └── Reference_Implementation/
│   │   ├── AFS_KEX_C128/               # C128 reference implementation
│   │   ├── AFS_KEX_C256/               # C256 reference implementation
│   │   └── AFS_KEX_C512/               # C512 reference implementation
│   └── Optimized_Implementation/       # AVX2 implementation
│   └── Additional_Implementation/      # ARM Cortex-M4 implementation
└── Test_Vector/
    ├── KAT_KEX_AFS_KEX_C128.txt        # C128 known-answer test vectors
    ├── KAT_KEX_AFS_KEX_C256.txt        # C256 known-answer test vectors
    └── KAT_KEX_AFS_KEX_C512.txt        # C512 known-answer test vectors
```

Each parameter set has a **self-contained ISO C reference implementation**. All three implementations share the same file layout.

## Building and testing

Each implementation has its own `Makefile` that builds the `kat_kex` executable. To build and test C128, run the following commands from the repository root. For C256 or C512, replace `AFS_KEX_C128` with `AFS_KEX_C256` or `AFS_KEX_C512`.

```bash
cd Implementations/Reference_Implementation/AFS_KEX_C128
make clean && make        # Build the executable in build/
make kat                  # Run the KATs and generate the test vectors
```

- `make kat` writes the test vectors to `../../../Test_Vector/KAT_KEX_<instance>.txt` and then runs `make clean`.
- `make clean` removes the `build/` directory and its contents.
