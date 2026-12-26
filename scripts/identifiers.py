"""The hash in the identifiers that bomsmith makes."""


def hash16(*fields):
    h = 0xcbf29ce484222325
    for byte in b"\x1f".join(f.encode() for f in fields):
        h = ((h ^ byte) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"
