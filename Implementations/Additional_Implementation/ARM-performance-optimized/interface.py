# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
import argparse

from mupq import mupq
from mupq import platforms


def parse_arguments():
    parser = argparse.ArgumentParser(description="PQM4 Specific Settings")
    parser.add_argument(
        "-p",
        "--platform",
        help="The PQM4 platform",
        choices=["stm32f4discovery", "mps2-an386"],
        default="stm32f4discovery",
    )
    parser.add_argument(
        "-o",
        "--opt",
        help="Optimization flags",
        choices=["speed", "size", "debug"],
        default="speed",
    )
    parser.add_argument(
        "-l", "--lto", help="Enable LTO flags", default=False, action="store_true"
    )
    parser.add_argument(
        "--no-aio", help="Disable all-in-one compilation", default=False, action="store_true"
    )
    parser.add_argument("-u", "--uart", default="/dev/ttyUSB0", help="Path to UART output")
    parser.add_argument("-i", "--iterations", type=int, default=1, help="Number of iterations for benchmarks")
    parser.add_argument("--baud", type=int, default=38400, help="STM32 UART baud rate")
    args, rest = parser.parse_known_args()
    if args.iterations < 1 or args.baud < 1:
        parser.error("--iterations and --baud must be positive")
    return args, rest


def get_platform(args, *, build_only=False):
    platform = None
    bin_type = 'bin'
    if not build_only:
        if args.platform == 'stm32f4discovery':
            platform = platforms.StLink(args.uart, baud=args.baud)
        elif args.platform == 'mps2-an386':
            platform = platforms.Qemu('qemu-system-arm', 'mps2-an386')
        else:
            raise NotImplementedError("Unsupported platform")
    settings = M4Settings(args.platform, args.opt, args.lto, not args.no_aio, args.iterations, bin_type)
    settings.makeflags.append(f"SERIAL_BAUD={args.baud}")
    return platform, settings


class M4Settings(mupq.PlatformSettings):
    #: Specify folders to include
    scheme_folders = [
        ("pqm4", "crypto_kex", ""),
    ]

    platform_memory = {
        'stm32f4discovery': 128*1024,
        'mps2-an386': 4096*1024,
    }

    def __init__(self, platform, opt="speed", lto=False, aio=False, iterations=1, binary_type='bin'):
        """Initialize with a specific platform"""
        import skiplist
        self.skip_list = []
        for impl in skiplist.skip_list:
            if impl['estmemory'] > self.platform_memory[platform]:
                impl = impl.copy()
                del impl['estmemory']
                self.skip_list.append(impl)
        self.skip_list.append({'implementation': 'vec'})
        self.binary_type = binary_type
        if opt not in ("speed", "size", "debug"):
            raise ValueError(f"Unsupported optimization mode {opt!r}")
        super(M4Settings, self).__init__()
        self.makeflags = [f"PLATFORM={platform}"]
        self.makeflags += [f"MUPQ_ITERATIONS={iterations}"]
        self.makeflags.append("OPT_SIZE=1" if opt == "size" else "OPT_SIZE=")
        self.makeflags.append("DEBUG=1" if opt == "debug" else "DEBUG=")
        self.iterations = iterations
        if lto:
            self.makeflags += ["LTO=1"]
        else:
            self.makeflags += ["LTO="]
        if aio:
            self.makeflags += ["AIO=1"]
        else:
            self.makeflags += ["AIO="]
