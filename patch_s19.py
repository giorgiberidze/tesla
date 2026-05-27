#!/usr/bin/env python3
"""Patch mapregion and country in a Tesla MCU S19 config file."""

import sys
import shutil
from pathlib import Path


def srec_checksum(hex_bytes: str) -> int:
    """Calculate S-record checksum: one's complement of low byte of sum."""
    total = sum(int(hex_bytes[i:i+2], 16) for i in range(0, len(hex_bytes), 2))
    return (~total) & 0xFF


def patch_srec(input_path: str, output_path: str, patches: dict):
    """
    patches: {address: bytes_to_write}
    Patches bytes in-place and recalculates checksums.
    """
    lines_out = []
    patched_addrs = set(patches.keys())
    applied = set()

    with open(input_path, 'r') as f:
        lines = f.readlines()

    for line in lines:
        stripped = line.rstrip('\r\n')
        rtype = stripped[:2]

        if rtype == 'S1':
            bc = int(stripped[2:4], 16)
            addr = int(stripped[4:8], 16)
            addr_hex_len = 4
            data_hex = stripped[8:8 + (bc - 3) * 2]
        elif rtype == 'S2':
            bc = int(stripped[2:4], 16)
            addr = int(stripped[4:10], 16)
            addr_hex_len = 6
            data_hex = stripped[10:10 + (bc - 4) * 2]
        elif rtype == 'S3':
            bc = int(stripped[2:4], 16)
            addr = int(stripped[4:12], 16)
            addr_hex_len = 8
            data_hex = stripped[12:12 + (bc - 5) * 2]
        else:
            lines_out.append(stripped + '\n')
            continue

        data_bytes = bytearray.fromhex(data_hex)
        data_len = len(data_bytes)
        modified = False

        for patch_addr, patch_bytes in patches.items():
            patch_end = patch_addr + len(patch_bytes)
            rec_end = addr + data_len

            # Check overlap
            if patch_addr < rec_end and patch_end > addr:
                for i, b in enumerate(patch_bytes):
                    offset = (patch_addr + i) - addr
                    if 0 <= offset < data_len:
                        data_bytes[offset] = b
                        applied.add(patch_addr)
                        modified = True

        if modified:
            addr_hex = f'{addr:0{addr_hex_len}X}'
            new_data_hex = data_bytes.hex().upper()
            # Recalculate checksum over: byte_count + addr + data
            checksum_input = f'{bc:02X}{addr_hex}{new_data_hex}'
            new_checksum = srec_checksum(checksum_input)
            stripped = f'{rtype}{bc:02X}{addr_hex}{new_data_hex}{new_checksum:02X}'

        lines_out.append(stripped + '\n')

    not_applied = patched_addrs - applied
    if not_applied:
        print(f'WARNING: patches not applied for addresses: {[hex(a) for a in not_applied]}')
    else:
        print(f'All {len(patches)} patches applied successfully.')

    with open(output_path, 'w') as f:
        f.writelines(lines_out)

    print(f'Written to {output_path}')


def main():
    if len(sys.argv) < 2:
        print('Usage: python3 patch_s19.py <input.S19> [output.S19]')
        sys.exit(1)

    input_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else input_path.replace('.S19', '_patched.S19')

    # Patches: address -> new bytes
    # mapregion us  →  mapregion eu   (at 0x1C620, offset of 'us' = +10)
    # country us    →  country ge     (at 0x1C6FB, offset of 'us' = +8)
    patches = {
        0x1C620 + 10: b'eu',   # mapregion us -> mapregion eu
        0x1C6FB + 8:  b'ge',   # country us   -> country ge
    }

    print(f'Input:  {input_path}')
    print(f'Output: {output_path}')
    print(f'Patches:')
    print(f'  0x{0x1C620 + 10:08X}: mapregion us -> mapregion eu')
    print(f'  0x{0x1C6FB + 8:08X}: country us   -> country ge')
    print()

    patch_srec(input_path, output_path, patches)


if __name__ == '__main__':
    main()
