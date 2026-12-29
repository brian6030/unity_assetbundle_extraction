import json
import hashlib
import mimetypes
import os
import shutil
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from clearheader import strip_file
from decrypt_2018 import decrypt_bundle_2018
from decrypt_2022 import decrypt_bundle_2022


APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR
PORT = 4173
DEFAULT_INPUT = ""
DEFAULT_OUTPUT = DATA_DIR / "decrypted"
MANIFEST_PATH = DATA_DIR / ".conversion_manifest.json"
LOCAL_INPUT_PATH = DATA_DIR / ".local_input_path"
DECRYPT_WORKERS = 2
MANIFEST_SAVE_INTERVAL = 100

jobs = {}
job_counter = 0
job_lock = threading.Lock()
conversion_lock = threading.Lock()
last_output_folder = DEFAULT_OUTPUT


def load_saved_input():
    try:
        saved_path = LOCAL_INPUT_PATH.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return DEFAULT_INPUT
    return saved_path if saved_path and Path(saved_path).is_dir() else DEFAULT_INPUT


def save_input_path(path):
    input_path = Path(path)
    if not input_path.is_dir():
        raise ValueError(f"Input folder does not exist: {input_path}")
    temporary_path = LOCAL_INPUT_PATH.with_name(LOCAL_INPUT_PATH.name + ".tmp")
    temporary_path.write_text(str(input_path.resolve()), encoding="utf-8")
    temporary_path.replace(LOCAL_INPUT_PATH)


def choose_folder(kind, current_path):
    if kind not in ("input", "output"):
        raise ValueError("Folder type must be input or output.")

    if current_path:
        initial_path = Path(current_path)
    elif kind == "input":
        saved_path = load_saved_input()
        initial_path = Path(saved_path) if saved_path else Path.home()
    else:
        initial_path = DEFAULT_OUTPUT
    if initial_path.is_file():
        initial_path = initial_path.parent
    if not initial_path.is_dir():
        initial_path = Path.home() if kind == "input" else DATA_DIR
    if not initial_path.is_dir():
        initial_path = DATA_DIR

    result = subprocess.run(
        [
            "python",
            str(APP_DIR / "folder_picker.py"),
            kind,
            str(initial_path)
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=300,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(message or f"Folder picker exited with code {result.returncode}.")
    return result.stdout.decode("utf-8").strip()


def count_suffix(directory, suffix):
    try:
        return sum(1 for path in Path(directory).iterdir()
                   if path.is_file() and path.name.endswith(suffix))
    except (FileNotFoundError, NotADirectoryError):
        return 0


def count_failed():
    try:
        text = (DATA_DIR / "fail.txt").read_text(encoding="utf-8").strip()
        return len([line for line in text.splitlines() if line])
    except FileNotFoundError:
        return 0


def inspect_sample(output_folder):
    try:
        sample = next(
            path for path in Path(output_folder).iterdir()
            if path.is_file() and path.name.endswith("_rm_new.unity3d")
        )
    except (StopIteration, FileNotFoundError, NotADirectoryError):
        return None

    first = sample.read_bytes()[:64]
    hex_bytes = " ".join(f"{byte:02X}" for byte in first)
    valid = first[:7] == b"UnityFS"
    return f"{sample.name}\n{hex_bytes}\nUnityFS at offset 0: {'YES' if valid else 'NO'}"


def file_signature(path):
    try:
        stat = Path(path).stat()
        return {
            "size": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
            "ctime_ns": stat.st_ctime_ns
        }
    except OSError:
        return None


def file_fingerprint(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_fingerprint(path, entry):
    signature = file_signature(path)
    if signature is None:
        raise FileNotFoundError(f"Input bundle not found: {path}")
    observed_fingerprint = entry.get("observed_fingerprint")
    if entry.get("source_signature") == signature and observed_fingerprint:
        return observed_fingerprint, signature

    fingerprint = file_fingerprint(path)
    if file_signature(path) != signature:
        raise RuntimeError(f"Input bundle changed while being read: {path}")
    entry["observed_fingerprint"] = fingerprint
    entry["source_signature"] = signature
    return fingerprint, signature


def load_manifest():
    try:
        value = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) and isinstance(value.get("files"), dict) else {"files": {}}
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {"files": {}}


def save_manifest(manifest):
    temporary_path = MANIFEST_PATH.with_name(MANIFEST_PATH.name + ".tmp")
    temporary_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    temporary_path.replace(MANIFEST_PATH)


def source_key(path):
    return os.path.normcase(str(Path(path).resolve()))


def manifest_entry(manifest, source):
    return manifest["files"].setdefault(source_key(source), {})


def valid_strip(entry, fingerprint):
    strip = entry.get("strip", {})
    output = Path(strip.get("path", ""))
    return (
        entry.get("fingerprint") == fingerprint
        and bool(strip.get("signature"))
        and file_signature(output) == strip["signature"]
    )


def valid_decrypt(entry, fingerprint, intermediate, output_path, version):
    decrypt = entry.get("decrypt", {})
    return (
        entry.get("fingerprint") == fingerprint
        and decrypt.get("version") == version
        and decrypt.get("intermediate") == str(intermediate.resolve())
        and decrypt.get("intermediate_signature") == file_signature(intermediate)
        and decrypt.get("path") == str(output_path.resolve())
        and bool(decrypt.get("signature"))
        and file_signature(output_path) == decrypt["signature"]
    )


def set_progress(job, phase, completed, total, skipped=0, current=""):
    with job_lock:
        job["progress"] = {
            "phase": phase,
            "completed": completed,
            "total": total,
            "skipped": skipped,
            "current": current
        }


def append_log(job, message):
    with job_lock:
        job["output"] += message


def set_job_status(job, status):
    with job_lock:
        job["status"] = status


def remove_file(path):
    try:
        Path(path).unlink()
    except FileNotFoundError:
        pass


def clear_directory(directory, suffix):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    for path in directory.iterdir():
        if path.is_file() and path.name.endswith(suffix):
            path.unlink()


def stage_files(sources, fingerprints, manifest, job):
    raw_dir = DATA_DIR / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    source_names = {source.name for source in sources}
    for existing in raw_dir.glob("*.unity3d"):
        if existing.name not in source_names:
            remove_file(existing)

    pending = []
    skipped = 0
    copied = 0
    set_progress(job, "Staging", 0, len(sources))
    for index, source_file in enumerate(sources, 1):
        fingerprint, source_signature = fingerprints[source_key(source_file)]
        entry = manifest_entry(manifest, source_file)
        cached = valid_strip(entry, fingerprint)
        if cached:
            skipped += 1
        staged_path = raw_dir / source_file.name
        staged_signature = file_signature(staged_path)
        did_copy = (
            staged_signature is None
            or staged_signature["size"] != source_signature["size"]
            or staged_signature["mtime_ns"] != source_signature["mtime_ns"]
            or entry.get("raw_fingerprint") != fingerprint
            or entry.get("raw_signature") != staged_signature
        )
        if did_copy:
            shutil.copy2(source_file, staged_path)
            entry["raw_signature"] = file_signature(staged_path)
            entry["raw_fingerprint"] = fingerprint
            copied += 1
        if not cached:
            pending.append(source_file)
        set_progress(job, "Staging", index, len(sources), skipped, source_file.name)
        if index == 1 or index % MANIFEST_SAVE_INTERVAL == 0 or index == len(sources):
            append_log(job, f"Staging {index}/{len(sources)}: {source_file.name}"
                       f"{' (cached intermediate)' if cached else ''}"
                       f"{' (copied)' if did_copy else ' (reused staged copy)'}\n")
    save_manifest(manifest)
    append_log(job, f"Staging complete: {copied} copied, {len(sources) - copied} reused, "
                    f"{skipped} cached for header stripping.\n")
    return pending


def execute_job(job_id, body):
    global last_output_folder
    job = jobs[job_id]
    try:
        input_folder = body.get("inputFolder", "").strip()
        if not input_folder:
            raise ValueError("Select an input folder before starting.")
        output_folder = Path(body.get("outputFolder") or str(DEFAULT_OUTPUT))
        last_output_folder = output_folder
        decrypted_output = output_folder / "bms"
        manifest = load_manifest()
        source_dir = Path(input_folder)
        if not source_dir.is_dir():
            raise ValueError(f"Input folder does not exist: {source_dir}")
        sources = sorted(
            (path for path in source_dir.iterdir()
             if path.is_file() and path.suffix.lower() == ".unity3d"),
            key=lambda path: path.name.lower()
        ) if source_dir.is_dir() else []
        action = body.get("action")
        version = body.get("version", "2018")
        if version not in ("2018", "2022"):
            raise ValueError("Bundle version must be 2018 or 2022.")
        decrypt_label = "Unity 2018.4 XOR" if version == "2018" else "Unity 2022.3 XOR"
        append_log(job, f"Selected decryption profile: {decrypt_label}.\n")

        if body.get("clearOutputs", True):
            if action != "decrypt":
                clear_directory(DATA_DIR / "unity3d2" / "bms", ".unity3d")
                clear_directory(DATA_DIR / "unity3d2" / "normal", ".unity3d")
            clear_directory(decrypted_output, ".unity3d")

        fingerprints = {}
        set_progress(job, "Inspecting", 0, len(sources))
        for index, source in enumerate(sources, 1):
            entry = manifest_entry(manifest, source)
            fingerprints[source_key(source)] = source_fingerprint(source, entry)
            set_progress(job, "Inspecting", index, len(sources), current=source.name)
        save_manifest(manifest)

        if action in ("all", "strip"):
            pending = stage_files(sources, fingerprints, manifest, job)
            failed = []
            skipped = len(sources) - len(pending)
            total = len(sources)
            completed = 0
            set_progress(job, "Header stripping", completed + skipped, total, skipped)
            for source in pending:
                # Remove prior outputs before replacing them so a failed strip cannot leave stale data.
                prior = manifest_entry(manifest, source)
                previous_strip = prior.get("strip", {}).get("path")
                if previous_strip:
                    remove_file(previous_strip)
                old_output = decrypted_output / f"{source.stem}_rm_new.unity3d"
                remove_file(old_output)

                result = strip_file(DATA_DIR / "raw" / source.name, DATA_DIR / "unity3d2")
                completed += 1
                if result is None:
                    failed.append(str(source))
                    prior.pop("fingerprint", None)
                    prior.pop("strip", None)
                    prior.pop("decrypt", None)
                    append_log(job, f"Header strip failed: {source.name} (UnityFS marker not at offset 0x20)\n")
                else:
                    fingerprint, signature = fingerprints[source_key(source)]
                    prior["fingerprint"] = fingerprint
                    prior["source_signature"] = signature
                    prior["observed_fingerprint"] = fingerprint
                    prior["raw_signature"] = file_signature(DATA_DIR / "raw" / source.name)
                    prior["raw_fingerprint"] = fingerprint
                    prior["strip"] = {
                        "path": str(result.resolve()),
                        "signature": file_signature(result)
                    }
                    prior.pop("decrypt", None)
                set_progress(job, "Header stripping", completed + skipped, total, skipped, source.name)
                if completed % MANIFEST_SAVE_INTERVAL == 0:
                    save_manifest(manifest)
                if result is not None and (
                    completed == 1
                    or completed % MANIFEST_SAVE_INTERVAL == 0
                    or completed == len(pending)
                ):
                    append_log(job, f"Header stripping {completed}/{len(pending)} processed.\n")

            save_manifest(manifest)
            (DATA_DIR / "fail.txt").write_text(
                "".join(f"{path}\n" for path in failed), encoding="utf-8"
            )
            append_log(job, f"Header stripping complete: {completed} processed, {skipped} cached, "
                            f"{len(failed)} failed.\n")

        if action in ("all", "decrypt"):
            output_files = DATA_DIR / "unity3d2" / "bms"
            output_files.mkdir(parents=True, exist_ok=True)
            decrypted_output.mkdir(parents=True, exist_ok=True)
            source_by_stem = {path.stem.lower(): path for path in sources}
            candidates = sorted(output_files.glob("*_rm.unity3d"), key=lambda path: path.name.lower())
            to_process = []
            skipped = 0
            cached_skipped = 0
            stale_skipped = 0
            unmatched_skipped = 0
            for intermediate in candidates:
                source = source_by_stem.get(intermediate.name[:-len("_rm.unity3d")].lower())
                if source is None:
                    skipped += 1
                    unmatched_skipped += 1
                    continue
                entry = manifest_entry(manifest, source) if source else {}
                fingerprint_data = fingerprints.get(source_key(source)) if source else None
                fingerprint = fingerprint_data[0] if fingerprint_data else None
                output_path = decrypted_output / f"{intermediate.stem}_new.unity3d"
                if source and not valid_strip(entry, fingerprint):
                    recorded_output = entry.get("decrypt", {}).get("path")
                    if recorded_output and Path(recorded_output).resolve() == output_path.resolve():
                        remove_file(output_path)
                        entry.pop("decrypt", None)
                    skipped += 1
                    stale_skipped += 1
                    continue
                if source and valid_decrypt(entry, fingerprint, intermediate, output_path, version):
                    skipped += 1
                    cached_skipped += 1
                    continue
                to_process.append((source, entry, fingerprint, intermediate, output_path))

            if cached_skipped or stale_skipped or unmatched_skipped:
                append_log(
                    job,
                    f"{decrypt_label} skipped {skipped}: {cached_skipped} cached, "
                    f"{stale_skipped} stale, {unmatched_skipped} outside selected input.\n"
                )
            total = len(candidates)
            completed = 0
            failed = 0
            set_progress(job, decrypt_label, skipped, total, skipped)
            append_log(job, f"{decrypt_label}: {len(to_process)} to process, {skipped} skipped; "
                            f"using at most {DECRYPT_WORKERS} workers.\n")

            def process_one(item):
                source, entry, fingerprint, intermediate, expected_output = item
                remove_file(expected_output)
                try:
                    if version == "2022":
                        decrypt_bundle_2022(intermediate, expected_output)
                    else:
                        decrypt_bundle_2018(intermediate, expected_output)
                    signature = file_signature(expected_output)
                except Exception:
                    remove_file(expected_output)
                    raise
                return item, signature

            if to_process:
                worker_count = min(DECRYPT_WORKERS, len(to_process))
                with ThreadPoolExecutor(max_workers=worker_count) as executor:
                    future_items = {
                        executor.submit(process_one, item): item
                        for item in to_process
                    }
                    for future in as_completed(future_items):
                        item = future_items[future]
                        source, entry, fingerprint, intermediate, expected_output = item
                        completed += 1
                        try:
                            _, signature = future.result()
                            if signature is None:
                                failed += 1
                                append_log(job, f"{decrypt_label} did not create expected output: {expected_output.name}\n")
                            else:
                                if source:
                                    entry["fingerprint"] = fingerprint
                                    entry["decrypt"] = {
                                        "version": version,
                                        "intermediate": str(intermediate.resolve()),
                                        "intermediate_signature": file_signature(intermediate),
                                        "path": str(expected_output.resolve()),
                                        "signature": signature
                                    }
                                if (
                                    completed == 1
                                    or completed % MANIFEST_SAVE_INTERVAL == 0
                                    or completed == len(to_process)
                                ):
                                    append_log(job, f"{decrypt_label} {completed}/{len(to_process)} processed.\n")
                        except Exception as error:
                            failed += 1
                            append_log(job, f"{decrypt_label} failed for {intermediate.name}: {error}\n")
                        set_progress(job, decrypt_label, completed + skipped, total, skipped, intermediate.name)
                        if completed % MANIFEST_SAVE_INTERVAL == 0:
                            save_manifest(manifest)
            save_manifest(manifest)
            append_log(job, f"{decrypt_label} complete: {completed - failed} successful, {failed} incomplete, "
                            f"{skipped} skipped.\n")
            if failed:
                raise RuntimeError(f"{decrypt_label} did not produce output for {failed} file(s)")

        append_log(job, "\nWorkflow complete.\n")
        set_job_status(job, "done")
        set_progress(job, "Complete", 1, 1)
    except Exception as error:
        append_log(job, f"\nError: {error}\n")
        set_job_status(job, "error")
    finally:
        conversion_lock.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "AssetBundleConverter/1.0"

    def log_message(self, format, *args):
        return

    def send_json(self, status, value):
        data = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 1_000_000:
            raise ValueError("Request body too large")
        body = self.rfile.read(length)
        return json.loads(body.decode("utf-8")) if body else {}

    def do_GET(self):
        parsed_url = urlparse(self.path)
        pathname = parsed_url.path

        if pathname == "/api/status":
            output = last_output_folder
            decrypted_output = output / "bms"
            self.send_json(200, {
                "defaultInput": load_saved_input(),
                "defaultOutput": str(output),
                "counts": {
                    "raw": count_suffix(DATA_DIR / "raw", ".unity3d"),
                    "normal": count_suffix(DATA_DIR / "unity3d2" / "normal", "_rm.unity3d"),
                    "bms": count_suffix(DATA_DIR / "unity3d2" / "bms", "_rm.unity3d"),
                    "output": count_suffix(decrypted_output, "_rm_new.unity3d"),
                    "failed": count_failed()
                },
                "sample": inspect_sample(decrypted_output)
            })
            return

        if pathname.startswith("/api/jobs/"):
            job_id = pathname.rsplit("/", 1)[1]
            offset_value = parse_qs(parsed_url.query).get("offset", ["0"])[0]
            try:
                requested_offset = max(0, int(offset_value))
            except ValueError:
                self.send_json(400, {"error": "Job log offset must be an integer."})
                return
            with job_lock:
                job = jobs.get(job_id)
                if job:
                    full_output = job["output"]
                    actual_offset = min(requested_offset, len(full_output))
                    snapshot = {
                        key: value for key, value in job.items()
                        if key != "output"
                    }
                    snapshot["output"] = full_output[actual_offset:]
                    snapshot["logOffset"] = len(full_output)
                else:
                    snapshot = None
            if snapshot is None:
                self.send_json(404, {"error": "Job not found"})
            else:
                self.send_json(200, snapshot)
            return

        relative = "index.html" if pathname == "/" else pathname.lstrip("/")
        file_path = (APP_DIR / relative).resolve()
        if APP_DIR not in file_path.parents and file_path != APP_DIR:
            self.send_json(403, {"error": "Forbidden"})
            return
        if not file_path.is_file():
            self.send_json(404, {"error": "File not found"})
            return

        content = file_path.read_bytes()
        content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self):
        pathname = urlparse(self.path).path
        if pathname == "/api/browse-folder":
            try:
                body = self.read_json()
                kind = body.get("kind")
                if kind not in ("input", "output"):
                    self.send_json(400, {"error": "Folder type must be input or output."})
                    return
                selected_path = choose_folder(kind, body.get("currentPath", ""))
                if selected_path and kind == "input":
                    save_input_path(selected_path)
                self.send_json(200, {"path": selected_path})
            except Exception as error:
                self.send_json(500, {"error": f"Folder picker failed: {error}"})
            return

        if pathname != "/api/jobs":
            self.send_json(405, {"error": "Method not allowed"})
            return
        try:
            body = self.read_json()
            action = body.get("action")
            if action not in ("strip", "decrypt", "all"):
                self.send_json(400, {"error": "Unknown action"})
                return
            version = body.get("version", "2018")
            if version not in ("2018", "2022"):
                self.send_json(400, {"error": "Bundle version must be 2018 or 2022."})
                return
            input_folder = body.get("inputFolder")
            if not isinstance(input_folder, str) or not input_folder.strip():
                self.send_json(400, {"error": "Select an input folder before starting."})
                return
            if not Path(input_folder).is_dir():
                self.send_json(400, {"error": f"Input folder does not exist: {input_folder}"})
                return
            save_input_path(input_folder)

            if not conversion_lock.acquire(blocking=False):
                self.send_json(409, {"error": "A conversion is already running."})
                return

            global job_counter
            worker_started = False
            try:
                with job_lock:
                    job_counter += 1
                    job_id = str(job_counter)
                    jobs[job_id] = {
                        "id": job_id,
                        "status": "running",
                        "output": "",
                        "progress": {"phase": "Starting", "completed": 0, "total": 0, "skipped": 0, "current": ""}
                    }
                worker = threading.Thread(
                    target=execute_job,
                    args=(job_id, body),
                    daemon=True
                )
                worker.start()
                worker_started = True
                self.send_json(202, {"id": job_id})
            except Exception:
                if not worker_started:
                    conversion_lock.release()
                raise
        except Exception as error:
            self.send_json(400, {"error": str(error)})


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"AssetBundle Cache Converter: http://127.0.0.1:{PORT}")
    server.serve_forever()
