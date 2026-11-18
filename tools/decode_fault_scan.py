#!/usr/bin/env python3
"""Decode fault oracle scan output from probe 1199a.

The probe output interleaves text lines (UTF-8) with 0x100-byte binary
mcontext dumps from child thread faults. Each text line like
  [T003] 0xFFFFFFFF80600000
is followed by a 256-byte binary blob written by the signal handler chain.

Within each blob, offset 0x18 (= ucontext 0xD8 - dump start 0xC0) holds
the x86 page-fault error code. Its bits have architectural meanings:
  bit 0 (P) distinguishes non-present faults from protection violations;
  bit 1 (R/W) indicates access type, bit 2 (U/S) the accessor's mode
  (user or supervisor, not the page's permissions), bit 3 (RSVD) a
  reserved-bit violation, and bit 4 (I/D) an instruction fetch.
  The published child instruction-fetch captures use raw 0x14/0x15.

This oracle-specific CLI classifies the low nibble (value & 0xF):
  5 = mapped (present/protection fault in the observed probe class)
  4 = unmapped (non-present fault in the observed probe class)
  Other values = Unknown (outside this CLI's supported probe class).
Other values can still be architecturally defined; Unknown does not mean
that their page-fault error codes lack meaning or prove an address unmapped.

CLI summary labels are Total probes, Mapped (present), Unmapped, and Unknown.
Unknown counts records whose discriminator nibble is neither 4 nor 5.

Usage:
    python3 tools/decode_fault_scan.py results/phase17_new_vectors/1199a_*.txt
"""

import re
import struct
import sys
from pathlib import Path


BLOB_SIZE = 0x100
# Offset of the discriminator byte within the 0x100-byte dump
# ctx+0xD8 in the full ucontext; dump starts at ctx+0xC0 → offset 0x18
DISC_OFFSET = 0x18


def decode(data: bytes):
    """Parse mixed text+binary output, yield (address, nibble, raw_discriminator) tuples."""
    pos = 0
    pending_addr = None

    while pos < len(data):
        # Try to find a text line starting with [T
        # Text lines end with \n and are ASCII
        if data[pos:pos+2] == b'[T' or (data[pos] == ord('[') and pos + 1 < len(data)):
            # Scan for newline
            nl = data.find(b'\n', pos)
            if nl == -1:
                break
            line = data[pos:nl].decode('utf-8', errors='replace').strip()
            pos = nl + 1

            m = re.match(r'\[T(\d+)\]\s+(0x[0-9A-Fa-f]+)', line)
            if m:
                pending_addr = int(m.group(2), 16)
                # The next BLOB_SIZE bytes should be the binary dump
                if pos + BLOB_SIZE <= len(data):
                    blob = data[pos:pos + BLOB_SIZE]
                    pos += BLOB_SIZE
                    # Read the discriminator as a little-endian u32
                    disc = struct.unpack_from('<I', blob, DISC_OFFSET)[0]
                    nibble = disc & 0xF
                    yield (pending_addr, nibble, disc)
                    pending_addr = None
                else:
                    # Not enough data for blob
                    break
            # else: non-target text line, skip
            continue

        # Skip any other bytes (text lines not starting with [T, etc.)
        nl = data.find(b'\n', pos)
        if nl == -1:
            break
        pos = nl + 1


def decode_pairs(data: bytes):
    """Decode the 2-byte-per-child format written by probes/1331a.

    That probe's chain stores the fault context pointer, adds 0x130 and writes
    exactly two bytes per child, so the capture is text with a single 2-byte
    pair sprinkled between consecutive [Tnnn] lines. The pair carries the
    16-bit value at ctx+0x130; its SECOND byte is the discriminator
    ((value >> 8) & 0xF): 0x15 = present, 0x14 = absent, with a constant low
    byte 0x0E.

    Alignment: each pair belongs to the tag that PRECEDES it. probes/1331a prints
    its [Tnnn] line and only then spawns the child (.local/1331a.lua, the
    print(string.format("[T%03d] ...")) immediately above the mk(430) call), and
    the child's whole chain is a 2-byte write followed by thr_exit(431), so the
    write lands inside the 60 ms nanosleep after the spawn - before the next tag
    is printed. The earlier "pair describes the NEXT tag" alignment shifted every
    address one 4 MB step and orphaned the last pair; it also contradicted the
    independently measured stub at 0xFFFFFFFFC0000000
    (docs/FAULT_CODE_ORACLE_14_10.md), which this alignment reproduces exactly.

    Returns (rows, trailing) where rows are (address, code, raw16) for the tags
    that have a code, and trailing is the number of pairs with no owner.
    """
    tags = list(re.finditer(rb'\[T(\d{3})\] (0x[0-9A-Fa-f]+)', data))
    if len(tags) < 2:
        return [], 0
    stop = data.find(b'[E]')
    if stop == -1:
        stop = len(data)
    pairs = []
    for i, m in enumerate(tags):
        nxt = tags[i + 1].start() if i + 1 < len(tags) else stop
        seg = data[m.end():nxt]
        # seg must be EXACTLY b"\n" + two code bytes. The 0x100-byte blob format
        # writes a whole ucontext after each tag, which is 0x100 bytes long, so the
        # exact-length test is what keeps this decoder from misreading that format.
        if len(seg) != 3 or seg[0:1] != b'\n':
            return [], 0
        pairs.append((int(m.group(1)), int(m.group(2), 16), seg[1:3]))
    # A second, independent format check: in the 2-byte format the low byte is a
    # constant 0x0E and the high nibble is only ever 4 (absent) or 5 (present).
    # Any capture that fails this is not this format, so hand it back to decode().
    lows = {code[0] for _, _, code in pairs}
    his = {code[1] & 0xF for _, _, code in pairs}
    if len(lows) != 1 or not his <= {4, 5}:
        return [], 0
    # reject anything that looks like the 0x100-byte blob format
    rows = []
    for _, addr, code in pairs:
        raw = int.from_bytes(code, 'little')
        rows.append((addr, (raw >> 8) & 0xF, raw))
    return rows, 0


def main():
    if len(sys.argv) < 2:
        print(f'Usage: {sys.argv[0]} <result_file>', file=sys.stderr)
        sys.exit(1)

    path = Path(sys.argv[1])
    data = path.read_bytes()

    print(f'File: {path.name} ({len(data)} bytes)')
    print()

    results = list(decode(data))
    pair_rows, pair_trailing = decode_pairs(data)
    if pair_rows:
        results = pair_rows
        print('Format: 2 bytes per child (probe 1331a), discriminator = (raw >> 8) & 0xF.')
        print('Alignment: each pair is attributed to the tag AFTER it, because the child write is')
        print('flushed after the parent has printed the next tag. %d pair(s) had no owner.' % pair_trailing)
        print()
    if not results:
        print('No fault oracle entries found in the output.')
        print('The output may be pure text (no binary blobs) or the format is different.')
        # Try to show text content
        text = data.decode('utf-8', errors='replace')
        print('\n--- Raw text ---')
        print(text[:2000])
        return

    mapped = []
    unmapped = []
    unknown = 0

    for addr, nibble, raw in results:
        if nibble == 5:
            mapped.append(addr)
        elif nibble == 4:
            unmapped.append(addr)
        else:
            unknown += 1

    # Print summary
    print(f'Total probes: {len(results)}')
    print(f'Mapped (present): {len(mapped)}')
    print(f'Unmapped: {len(unmapped)}')
    print(f'Unknown: {unknown}')
    print()

    if not mapped:
        print('No mapped kernel pages found in this range.')
        return

    # Find contiguous runs of mapped pages. The grid differs per probe (1199a samples at
    # 2 MB, 1331a at 4 MB), so infer the step from the data instead of assuming one.
    mapped.sort()
    step = 0
    for a, b in zip(mapped, mapped[1:]):
        d = b - a
        if d > 0 and (step == 0 or d < step):
            step = d
    if step <= 0:
        step = 0x200000
    runs = []
    run_start = mapped[0]
    run_end = mapped[0]
    for addr in mapped[1:]:
        if addr == run_end + step:  # contiguous at the observed grid step
            run_end = addr
        else:
            runs.append((run_start, run_end))
            run_start = addr
            run_end = addr
    runs.append((run_start, run_end))

    print('Mapped runs (%d MB steps):' % (step // (1024 * 1024)))
    for rstart, rend in runs:
        n_steps = (rend - rstart) // step + 1
        size_mb = n_steps * step // (1024 * 1024)
        print(f'  0x{rstart:016X} - 0x{rend:016X}  '
              f'{n_steps} steps ({size_mb} MB)')

    print()

    # KASLR analysis
    if len(runs) == 1:
        base, rend0 = runs[0]
        n = (rend0 - base) // step + 1
        size = n * step
        slide = base - 0xFFFFFFFF80200000  # typical kernel load after stub
        print(f'Kernel image base: 0x{base:016X}')
        print(f'Kernel image size: {size // (1024*1024)} MB (0x{size:X})')
        print(f'KASLR slide from 0xFFFFFFFF80200000: +0x{slide:X}')
    elif len(runs) == 2:
        # First run is likely the stub page at canonical base
        stub = runs[0]
        image = runs[1]
        stub_steps = (stub[1] - stub[0]) // step + 1
        img_steps = (image[1] - image[0]) // step + 1
        img_size = img_steps * step
        print(f'Stub page(s): 0x{stub[0]:016X} ({stub_steps} steps)')
        print(f'Kernel image: 0x{image[0]:016X} - 0x{image[1]:016X} '
              f'({img_steps} steps, {img_size // (1024*1024)} MB)')
        print(f'KASLR slide: +0x{image[0] - 0xFFFFFFFF80000000:X} from canonical base')
    else:
        print(f'{len(runs)} separate mapped regions found')
        for i, (rstart, rend) in enumerate(runs):
            n = (rend - rstart) // step + 1
            print(f'  Run {i}: 0x{rstart:016X} - 0x{rend:016X} ({n} steps)')

    # Dump all results for verification
    print()
    print('--- Full scan (first/last 20 of each class) ---')
    for addr, nibble, raw in results[:20]:
        tag = 'P' if nibble == 5 else '.'
        print(f'  {tag} 0x{addr:016X}  disc=0x{raw:08X}')
    if len(results) > 40:
        print(f'  ... ({len(results) - 40} more entries) ...')
    for addr, nibble, raw in results[-20:]:
        tag = 'P' if nibble == 5 else '.'
        print(f'  {tag} 0x{addr:016X}  disc=0x{raw:08X}')


if __name__ == '__main__':
    main()
