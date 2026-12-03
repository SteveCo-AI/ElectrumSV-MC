#!/usr/bin/env python3
"""Independently decode the synthetic SVG fixtures from the private Wry receive test."""
import argparse
import ctypes as c
from pathlib import Path
import subprocess

# ABI: quirc 927d680, lib/quirc.h (ISC license), https://github.com/dlbeer/quirc
class Point(c.Structure):
    _fields_ = [("x", c.c_int), ("y", c.c_int)]


class Code(c.Structure):
    _fields_ = [("corners", Point * 4), ("size", c.c_int), ("bitmap", c.c_uint8 * ((177 * 177 + 7) // 8))]


class Data(c.Structure):
    _fields_ = [("version", c.c_int), ("ecc", c.c_int), ("mask", c.c_int), ("kind", c.c_int),
                ("payload", c.c_uint8 * 8896), ("length", c.c_int), ("eci", c.c_uint32)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    library = c.CDLL("libquirc.so.1")
    library.quirc_new.restype = c.c_void_p
    library.quirc_resize.argtypes = [c.c_void_p, c.c_int, c.c_int]
    library.quirc_begin.argtypes = [c.c_void_p, c.POINTER(c.c_int), c.POINTER(c.c_int)]
    library.quirc_begin.restype = c.POINTER(c.c_uint8)
    library.quirc_end.argtypes = [c.c_void_p]
    library.quirc_count.argtypes = [c.c_void_p]
    library.quirc_extract.argtypes = [c.c_void_p, c.c_int, c.POINTER(Code)]
    library.quirc_decode.argtypes = [c.POINTER(Code), c.POINTER(Data)]
    library.quirc_destroy.argtypes = [c.c_void_p]
    for name in ("payment", "address"):
        expected = (args.directory / f"{name}.txt").read_bytes()
        for size in (120, 400):
            pixels = subprocess.run(["magick", "-background", "white", str(args.directory / f"{name}.svg"),
                                     "-resize", f"{size}x{size}!", "-alpha", "remove", "-colorspace", "Gray", "-depth", "8", "gray:-"],
                                    check=True, capture_output=True, timeout=15).stdout
            if len(pixels) != size * size:
                raise RuntimeError(f"{name}: unexpected image size")
            recognizer = library.quirc_new()
            if not recognizer:
                raise RuntimeError("quirc allocation failed")
            try:
                if library.quirc_resize(recognizer, size, size) != 0:
                    raise RuntimeError("quirc resize failed")
                width, height = c.c_int(), c.c_int()
                buffer = library.quirc_begin(recognizer, c.byref(width), c.byref(height))
                if not buffer or (width.value, height.value) != (size, size):
                    raise RuntimeError("quirc image buffer mismatch")
                c.memmove(buffer, pixels, len(pixels))
                library.quirc_end(recognizer)
                if library.quirc_count(recognizer) != 1:
                    raise RuntimeError(f"{name}: QR not uniquely detected at {size}px")
                code, decoded = Code(), Data()
                library.quirc_extract(recognizer, 0, c.byref(code))
                error = library.quirc_decode(c.byref(code), c.byref(decoded))
                if error or not 0 <= decoded.length <= len(decoded.payload):
                    raise RuntimeError(f"{name}: QR decode failed at {size}px (code {error})")
                if bytes(decoded.payload[:decoded.length]) != expected:
                    raise RuntimeError(f"{name}: decoded payload differs at {size}px")
            finally:
                library.quirc_destroy(recognizer)
    print("QUIRC_PASS synthetic payment and address QR decoded at 120px and 400px")


if __name__ == "__main__":
    main()
