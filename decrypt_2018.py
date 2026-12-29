import shutil
from pathlib import Path


KNOWN_HEADER = b"\0\0\0\x06" + b"5.x.x\0" + b"2018.4"
HEADER_START = 8
HEADER_END = 136


def decrypt_bundle_2018(source, destination):
    source = Path(source)
    destination = Path(destination)

    with source.open("rb") as input_file:
        header = bytearray(input_file.read(HEADER_END))
        if len(header) != HEADER_END or not header.startswith(b"UnityFS\0"):
            raise ValueError(f"{source.name} is not a complete stripped UnityFS bundle.")

        key = bytes(header[HEADER_START + index] ^ value for index, value in enumerate(KNOWN_HEADER))
        for offset in range(HEADER_START, HEADER_END):
            header[offset] ^= key[(offset - HEADER_START) % len(key)]

        format_version = int.from_bytes(header[8:12], "big")
        version_strings = bytes(header[12:HEADER_END]).split(b"\0", 2)
        engine_version = version_strings[1] if len(version_strings) > 1 else b""
        if format_version != 6 or not engine_version.startswith(b"2018.4"):
            decoded_engine = engine_version.decode("ascii", errors="replace")
            raise ValueError(
                f"{source.name} does not match the Unity 2018.4 profile "
                f"(format {format_version}, engine {decoded_engine!r})."
            )

        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(destination.name + ".tmp")
        try:
            with temporary.open("wb") as output_file:
                output_file.write(header)
                shutil.copyfileobj(input_file, output_file, 1024 * 1024)
            temporary.replace(destination)
        except Exception:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            raise

    return destination
