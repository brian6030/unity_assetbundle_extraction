import shutil
from pathlib import Path


XOR_KEY = bytes.fromhex("1b 59 62 33 78 76 45 b3 5b 48 39 d7 9c 21 89 94")
HEADER_END = 136


def decrypt_bundle_2022(source, destination):
    source = Path(source)
    destination = Path(destination)
    source_size = source.stat().st_size

    with source.open("rb") as input_file:
        header = bytearray(input_file.read(HEADER_END))
        if len(header) != HEADER_END or not header.startswith(b"UnityFS\0"):
            raise ValueError(f"{source.name} is not a complete stripped UnityFS bundle.")

        seed = source_size & 0xF
        for offset in range(8, HEADER_END):
            header[offset] ^= XOR_KEY[(offset + seed) & 0xF]

        format_version = int.from_bytes(header[8:12], "big")
        version_strings = bytes(header[12:HEADER_END]).split(b"\0", 2)
        engine_version = version_strings[1] if len(version_strings) > 1 else b""
        if format_version != 8 or not engine_version.startswith(b"2022."):
            decoded_engine = engine_version.decode("ascii", errors="replace")
            raise ValueError(
                f"{source.name} does not match the Unity 2022 profile "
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
