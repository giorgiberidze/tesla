#!/usr/bin/env python3
"""Extract ASCII text from Motorola S19 (SREC) files."""

import sys
import os


def parse_srec(filepath):
    data = {}  # address -> byte

    with open(filepath, 'r') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            record_type = line[:2]

            if record_type == 'S1':
                byte_count = int(line[2:4], 16)
                address = int(line[4:8], 16)
                data_end = 4 + (byte_count - 3) * 2  # exclude addr(2) + checksum(1)
                raw_data = bytes.fromhex(line[8:8 + (byte_count - 3) * 2])
            elif record_type == 'S2':
                byte_count = int(line[2:4], 16)
                address = int(line[4:10], 16)
                raw_data = bytes.fromhex(line[10:10 + (byte_count - 4) * 2])
            elif record_type == 'S3':
                byte_count = int(line[2:4], 16)
                address = int(line[4:12], 16)
                raw_data = bytes.fromhex(line[12:12 + (byte_count - 5) * 2])
            else:
                continue

            for i, b in enumerate(raw_data):
                data[address + i] = b

    return data


def extract_ascii(data, min_length=4):
    if not data:
        return []

    addresses = sorted(data.keys())
    results = []
    current_start = None
    current_bytes = []

    for addr in addresses:
        b = data[addr]
        is_printable = 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)

        if is_printable:
            if current_start is None:
                current_start = addr
            current_bytes.append(b)
        else:
            if current_bytes and len(current_bytes) >= min_length:
                results.append((current_start, bytes(current_bytes).decode('ascii', errors='replace')))
            current_start = None
            current_bytes = []

    if current_bytes and len(current_bytes) >= min_length:
        results.append((current_start, bytes(current_bytes).decode('ascii', errors='replace')))

    return results


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 s19_to_ascii.py <file.S19> [min_length] [output.txt]")
        sys.exit(1)

    filepath = sys.argv[1]
    min_length = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    output_file = sys.argv[3] if len(sys.argv) > 3 else None

    print(f"Parsing {filepath}...")
    data = parse_srec(filepath)
    print(f"Total bytes loaded: {len(data)}")

    strings = extract_ascii(data, min_length)
    print(f"ASCII strings found: {len(strings)}\n")

    lines = []
    for addr, text in strings:
        line = f"0x{addr:08X}: {text}"
        lines.append(line)

    output = '\n'.join(lines)

    if output_file:
        with open(output_file, 'w') as f:
            f.write(output + '\n')
        print(f"Saved to {output_file}")
    else:
        print(output)


if __name__ == '__main__':
    main()
