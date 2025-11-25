#!/usr/bin/env python3
import struct
import binascii
import argparse

def binary_sid_to_string(binary_sid_hex):
    # Remove leading 0x if present and convert to bytes
    binary_sid_hex = binary_sid_hex.strip()
    if binary_sid_hex.startswith("0x") or binary_sid_hex.startswith("0X"):
        binary_sid_hex = binary_sid_hex[2:]
    binary_sid = binascii.unhexlify(binary_sid_hex)

    # Parse SID structure
    revision = binary_sid[0]
    sub_authority_count = binary_sid[1]
    identifier_authority = struct.unpack('>Q', b'\x00\x00' + binary_sid[2:8])[0]
    sub_authorities = struct.unpack('<' + 'I' * sub_authority_count, binary_sid[8:8 + 4 * sub_authority_count])

    # Build SID string
    sid_str = f'S-{revision}-{identifier_authority}'
    for sa in sub_authorities:
        sid_str += f'-{sa}'
    return sid_str


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Convert a binary MSSQL SID to string format.")
    parser.add_argument("-i", "--input", required=True, help="Binary SID in hex format (e.g., 0x010500...)")
    args = parser.parse_args()

    try:
        sid_string = binary_sid_to_string(args.input)
        print(sid_string)
    except Exception as e:
        print("Error converting SID:", e)
