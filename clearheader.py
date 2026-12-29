import argparse
import glob
from pathlib import Path


DEFAULT_OUTPUT = "unity3d2"


def strip_file(source, output_dir):
    source = Path(source)
    data = source.read_bytes()
    if data.find(b"UnityFS") != 32:
        return None

    data = data[32:]
    folder = Path(output_dir) / ("normal" if data.find(b"2018") == 18 else "bms")
    folder.mkdir(parents=True, exist_ok=True)
    output = folder / f"{source.stem}_rm.unity3d"
    output.write_bytes(data)
    return output


def parse_args():
    parser = argparse.ArgumentParser(description="Strip 32-byte Unity AssetBundle wrapper headers.")
    parser.add_argument("--input", required=True, help="Folder containing source .unity3d files.")
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--fail", default="fail.txt")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    in_dir = Path(args.input)
    out_dir = Path(args.output)
    out_norm = out_dir / "normal"
    out_bms = out_dir / "bms"
    out_norm.mkdir(parents=True, exist_ok=True)
    out_bms.mkdir(parents=True, exist_ok=True)

    fps = sorted(glob.glob(str(in_dir / "*.unity3d")))
    print(f"file num {len(fps)}")

    fail_path = Path(args.fail)
    fail_path.parent.mkdir(parents=True, exist_ok=True)
    with fail_path.open("w", encoding="utf-8") as fail_out:
        for fc, fp in enumerate(fps):
            print(f"{fc}/{len(fps)}:{fp}")
            fp_out = strip_file(fp, out_dir)
            if fp_out is None:
                fail_out.write(f"{fp}\n")
                continue
            print(fp_out)