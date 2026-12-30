# SPDX-License-Identifier: Apache-2.0 or CC0-1.0
from mupq import mupq

import abc
import re
import serial
import subprocess
import os
import tqdm


class Qemu(mupq.Platform):

    start_pat = re.compile('.*={4,}\n', re.DOTALL)
    end_pat = re.compile('#\n', re.DOTALL)

    def __init__(self, qemu, machine):
        super().__init__()
        self.qemu = qemu
        self.machine = machine
        self.platformname = "qemu"

    def __enter__(self):
        return super().__enter__()

    def __exit__(self, *args, **kwargs):
        return super().__exit__(*args, **kwargs)

    def run(self, binary_path, expiterations=1):
        if expiterations > 1:
            pb = tqdm.tqdm(total=expiterations, leave=False, desc="Running...")
        args = [
            self.qemu,
            "-M",
            self.machine,
            "-nographic",
            "-semihosting",
            "-kernel",
            binary_path,
        ]
        self.log.info(f'Running QEMU: {" ".join(args)}')
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                encoding="ascii", timeout=300, check=True)
        output = result.stdout
        start = self.start_pat.search(output)
        end = self.end_pat.search(output, start.end()) if start else None
        if expiterations > 1:
            pb.update(output.count("+"))
            pb.close()
        if not end:
            raise RuntimeError("Missing QEMU output delimiter")
        return output[start.end():end.start()]


class SerialCommsPlatform(mupq.Platform):

    # The start marker contains at least four equal signs.
    start_pat = re.compile(b'.*={4,}\n', re.DOTALL)

    def __init__(self, tty="/dev/ttyACM0", baud=38400, timeout=5):
        super().__init__()
        self._dev = serial.Serial(tty, baud, timeout=timeout)

    def __enter__(self):
        return super().__enter__()

    def __exit__(self, *args, **kwargs):
        self._dev.close()
        return super().__exit__(*args, **kwargs)

    def run(self, binary_path, expiterations=1):
        if expiterations > 1:
            pb = tqdm.tqdm(total=expiterations, leave=False, desc="Running...")
        self._dev.reset_input_buffer()
        self.flash(binary_path)
        start = self._dev.read_until(b'\n')
        if not self.start_pat.fullmatch(start):
            raise RuntimeError(f"Invalid or missing UART start marker: {start!r}")
        output = bytearray()
        while True:
            # Bulk reads avoid overrunning the host UART during long ICCS vectors.
            data = self._dev.read(self._dev.in_waiting or 1)
            if not data:
                raise TimeoutError("Timed out waiting for UART data")
            chunk, marker, _ = data.partition(b'#')
            output.extend(chunk)
            if expiterations > 1:
                pb.update(chunk.count(b"+"))
            if marker:
                break
        if expiterations > 1:
            pb.close()
        return output.decode("ascii")

    @abc.abstractmethod
    def flash(self, binary_path):
        pass


class StLink(SerialCommsPlatform):
    def flash(self, binary_path):
        extraargs = []
        if os.getenv("MUPQ_ST_FLASH_ARGS") is not None:
            extraargs = os.getenv("MUPQ_ST_FLASH_ARGS").split()
        subprocess.check_call(
            ["st-flash"] + extraargs + ["--reset", "write", binary_path, "0x8000000"],
            stdout=subprocess.DEVNULL,
        )
