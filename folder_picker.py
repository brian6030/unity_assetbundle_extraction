import sys
from tkinter import Tk, filedialog


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("input", "output"):
        print("Usage: folder_picker.py input|output initial-folder", file=sys.stderr)
        return 2

    kind, initial_folder = sys.argv[1:]
    root = Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    try:
        selected = filedialog.askdirectory(
            parent=root,
            title="Select input cache folder" if kind == "input" else "Select decrypted output folder",
            initialdir=initial_folder,
            mustexist=True
        )
    finally:
        root.destroy()

    if selected:
        sys.stdout.buffer.write(selected.encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
