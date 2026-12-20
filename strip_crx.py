#!/usr/bin/env python3
"""Strip the CRX2/CRX3 binary header, leaving a plain zip archive.

CRX layout:
  magic       4 bytes  "Cr24"
  version     4 bytes  uint32 LE (2 or 3)
  --- crx2 ---
  pubkey_len  4 bytes  uint32 LE
  sig_len     4 bytes  uint32 LE
  pubkey, sig, then zip data
  --- crx3 ---
  header_len  4 bytes  uint32 LE   (length of a protobuf CrxFileHeader)
  header (protobuf, ignored), then zip data

Usage: strip_crx.py in.crx out.zip
"""
import struct
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: strip_crx.py in.crx out.zip")
    in_path, out_path = sys.argv[1], sys.argv[2]
    with open(in_path, "rb") as f:
        data = f.read()
    if data[:4] != b"Cr24":
        sys.exit(f"not a CRX file (bad magic): {data[:4]!r}")
    version = struct.unpack("<I", data[4:8])[0]
    if version == 2:
        pubkey_len, sig_len = struct.unpack("<II", data[8:16])
        offset = 16 + pubkey_len + sig_len
    elif version == 3:
        header_len = struct.unpack("<I", data[8:12])[0]
        offset = 12 + header_len
    else:
        sys.exit(f"unsupported CRX version: {version}")
    with open(out_path, "wb") as f:
        f.write(data[offset:])


if __name__ == "__main__":
    main()
