"""Securely acquire selected DEDALE ZIP members using HTTP ranges."""

import argparse
import bz2
import hashlib
import io
import json
import re
import subprocess
import tempfile
import time
import zipfile
import zlib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

OUTPUT_DIR = (
    ROOT
    / "data/raw/public_datasets/dedale"
    / "winlogbeat/held_out"
)

EVIDENCE_DIR = ROOT / "results/private/dataset_research"

REPORT_PATH = (
    EVIDENCE_DIR
    / "dedale_remote_member_acquisition.json"
)

ARCHIVE_URL = (
    "https://entrepot.recherche.data.gouv.fr"
    "/api/access/datafile/717892"
)

ARCHIVE_SIZE = 27_123_250_952

PUBLISHER_MD5 = "7af54ba2977f7535d4c07beb6b1ec657"

CURL = Path(r"C:\Windows\System32\curl.exe")

BLOCK_SIZE = 4 * 1024 * 1024
MAX_READ_SIZE = 16 * 1024 * 1024
MAX_MEMBER_SIZE = 512 * 1024 * 1024
MAX_TRANSFER_BYTES = 2 * 1024 * 1024 * 1024

MAX_ATTEMPTS = 3

TARGET_PREFIXES = (
    "D15_H11_2025-01-06T11_winlogbeat_",
    "D16_H11_2025-01-07T11_winlogbeat_",
    "D19_H11_2025-01-10T11_winlogbeat_",
)


def sha256_file(path: Path) -> str:
    """Calculate SHA-256 without loading the complete file."""
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


class RemoteZipReader(io.RawIOBase):
    """Provide bounded seekable access to a remote ZIP archive."""

    def __init__(self):
        super().__init__()

        self.position = 0

        self.cache_start = -1
        self.cache_data = b""

        self.downloaded_bytes = 0
        self.request_count = 0

        self.temp_dir = tempfile.TemporaryDirectory(
            prefix="wetd_remote_zip_",
            dir=OUTPUT_DIR,
        )

        self.header_path = (
            Path(self.temp_dir.name) / "headers.txt"
        )

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            position = offset

        elif whence == io.SEEK_CUR:
            position = self.position + offset

        elif whence == io.SEEK_END:
            position = ARCHIVE_SIZE + offset

        else:
            raise ValueError("Invalid seek mode.")

        if position < 0:
            raise ValueError("Negative seek position.")

        self.position = position

        return self.position

    def _fetch_once(self, start, end):
        expected_size = end - start + 1

        if (
            self.downloaded_bytes + expected_size + 1
            > MAX_TRANSFER_BYTES
        ):
            raise RuntimeError("Transfer budget exceeded.")

        self.header_path.unlink(missing_ok=True)

        command = [
            str(CURL),
            "--location",
            "--max-redirs", "5",
            "--connect-timeout", "20",
            "--max-time", "120",
            "--proto", "=https",
            "--proto-redir", "=https",
            "--range", f"{start}-{end}",
            "--max-filesize", str(expected_size),
            "--header", "Accept-Encoding: identity",
            "--fail",
            "--silent",
            "--show-error",
            "--dump-header", str(self.header_path),
            "--output", "-",
            ARCHIVE_URL,
        ]

        self.request_count += 1

        with subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            if process.stdout is None:
                raise RuntimeError("Missing cURL output pipe.")

            try:
                data = process.stdout.read(
                    expected_size + 1
                )

                self.downloaded_bytes += len(data)

                if len(data) > expected_size:
                    process.kill()

                    raise RuntimeError(
                        "Server exceeded requested range."
                    )

                exit_code = process.wait(timeout=10)

            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

        if exit_code != 0:
            raise RuntimeError(
                f"cURL failed with exit code {exit_code}."
            )

        if len(data) != expected_size:
            raise RuntimeError(
                "Incomplete HTTP range response."
            )

        headers = self.header_path.read_text(
            encoding="iso-8859-1"
        )

        blocks = [
            block
            for block in re.split(
                r"\r?\n\r?\n", headers
            )
            if block.startswith("HTTP/")
        ]

        if not blocks:
            raise RuntimeError(
                "Missing HTTP response headers."
            )

        final_header = blocks[-1]

        lines = final_header.splitlines()

        if not re.match(
            r"^HTTP/\S+\s+206(?:\s|$)",
            lines[0],
        ):
            raise RuntimeError(
                "Expected HTTP 206 Partial Content."
            )

        fields = {}

        for line in lines[1:]:
            if ":" not in line:
                continue

            key, value = line.split(":", 1)

            fields[key.strip().lower()] = value.strip()

        expected_range = (
            f"bytes {start}-{end}/{ARCHIVE_SIZE}"
        )

        if fields.get("content-range") != expected_range:
            raise RuntimeError(
                "Content-Range validation failed."
            )

        if fields.get("content-length") not in {
            None,
            str(expected_size),
        }:
            raise RuntimeError(
                "Content-Length validation failed."
            )

        if fields.get("content-encoding") not in {
            None,
            "identity",
        }:
            raise RuntimeError(
                "Unexpected content encoding."
            )

        self.header_path.unlink(missing_ok=True)

        return data

    def _fetch_range(self, start, end):
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                return self._fetch_once(start, end)

            except (
                OSError,
                RuntimeError,
                subprocess.SubprocessError,
            ) as exc:
                print(
                    f"Range attempt {attempt}/"
                    f"{MAX_ATTEMPTS} failed: {exc}",
                    flush=True,
                )

                if attempt == MAX_ATTEMPTS:
                    raise

                time.sleep(2 ** attempt)

        raise RuntimeError("Range request failed.")

    def _load_block(self, position):
        start = (
            position // BLOCK_SIZE
        ) * BLOCK_SIZE

        end = min(
            start + BLOCK_SIZE - 1,
            ARCHIVE_SIZE - 1,
        )

        self.cache_data = self._fetch_range(
            start,
            end,
        )

        self.cache_start = start

    def read(self, size=-1):
        if self.closed:
            raise ValueError("Reader is closed.")

        remaining = max(
            0,
            ARCHIVE_SIZE - self.position,
        )

        if size is None or size < 0:
            size = remaining

        size = min(size, remaining)

        if size > MAX_READ_SIZE:
            raise RuntimeError(
                "Requested read exceeds safety limit."
            )

        if size == 0:
            return b""

        result = bytearray()

        while len(result) < size:
            cache_end = (
                self.cache_start
                + len(self.cache_data)
            )

            if not (
                self.cache_start
                <= self.position
                < cache_end
            ):
                self._load_block(self.position)

            offset = (
                self.position - self.cache_start
            )

            available = (
                len(self.cache_data) - offset
            )

            count = min(
                size - len(result),
                available,
            )

            result.extend(
                self.cache_data[
                    offset:offset + count
                ]
            )

            self.position += count

        return bytes(result)

    def close(self):
        if not self.closed:
            self.cache_data = b""
            self.temp_dir.cleanup()

        super().close()


def select_members(archive):
    """Resolve exact members through the ZIP central directory."""
    selected = []

    for prefix in TARGET_PREFIXES:
        matches = []

        for info in archive.infolist():
            filename = Path(info.filename).name

            if (
                filename.startswith(prefix)
                and filename.endswith(".jsonl.bz2")
                and not info.is_dir()
            ):
                matches.append(info)

        if len(matches) != 1:
            raise RuntimeError(
                f"Expected exactly one member: {prefix}"
            )

        info = matches[0]

        if not 0 < info.file_size <= MAX_MEMBER_SIZE:
            raise RuntimeError(
                "Member size exceeds acquisition limit."
            )

        if info.compress_size > MAX_MEMBER_SIZE:
            raise RuntimeError(
                "Compressed member exceeds size limit."
            )

        if info.flag_bits & 1:
            raise RuntimeError(
                "Encrypted ZIP members are unsupported."
            )

        selected.append(info)

    return selected


def validate_bzip2(path):
    """Read the entire BZip2 stream and verify decompression."""
    total_bytes = 0

    with bz2.open(path, "rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            total_bytes += len(chunk)

    if total_bytes == 0:
        raise RuntimeError("Empty BZip2 telemetry.")

    return total_bytes


def verify_existing_member(path, info):
    """Verify an existing file without overwriting it."""
    if path.stat().st_size != info.file_size:
        raise RuntimeError(
            f"Existing file size mismatch: {path.name}"
        )

    crc = 0

    with path.open("rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b"",
        ):
            crc = zlib.crc32(chunk, crc)

    if crc & 0xFFFFFFFF != info.CRC:
        raise RuntimeError(
            f"Existing file CRC mismatch: {path.name}"
        )

    return validate_bzip2(path)


def acquire_member(archive, info):
    """Acquire one ZIP member and validate it before publication."""
    filename = Path(info.filename).name

    destination = OUTPUT_DIR / filename

    partial = OUTPUT_DIR / (
        filename + ".part"
    )

    print(
        f"\nAcquiring: {filename}",
        flush=True,
    )

    if destination.exists():
        uncompressed_bytes = verify_existing_member(
            destination,
            info,
        )

        status = "existing_verified"

    else:
        if partial.exists():
            raise FileExistsError(
                f"Partial file already exists: {partial.name}"
            )

        copied = 0
        crc = 0

        try:
            with (
                archive.open(info, "r") as source,
                partial.open("xb") as target,
            ):
                while True:
                    chunk = source.read(
                        1024 * 1024
                    )

                    if not chunk:
                        break

                    copied += len(chunk)

                    if copied > info.file_size:
                        raise RuntimeError(
                            "Member exceeded declared size."
                        )

                    crc = zlib.crc32(
                        chunk,
                        crc,
                    )

                    target.write(chunk)

                    if copied % (
                        16 * 1024 * 1024
                    ) == 0:
                        print(
                            f"  Received {copied:,} / "
                            f"{info.file_size:,} bytes",
                            flush=True,
                        )

            if copied != info.file_size:
                raise RuntimeError(
                    "Member size mismatch."
                )

            if crc & 0xFFFFFFFF != info.CRC:
                raise RuntimeError(
                    "ZIP member CRC mismatch."
                )

            uncompressed_bytes = validate_bzip2(
                partial
            )

            if destination.exists():
                raise FileExistsError(destination)

            partial.rename(destination)

            status = "downloaded"

        except BaseException:
            partial.unlink(missing_ok=True)
            raise

    result = {
        "filename": filename,
        "archive_member": info.filename,
        "size_bytes": destination.stat().st_size,
        "zip_compressed_size": info.compress_size,
        "zip_crc32": f"{info.CRC:08x}",
        "zip_crc_verified": True,
        "bzip2_validation_passed": True,
        "decompressed_size_bytes": uncompressed_bytes,
        "sha256": sha256_file(destination),
        "status": status,
    }

    print(
        json.dumps(result, indent=2),
        flush=True,
    )

    return result


def main():
    """Inspect or acquire selected remote archive members."""
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--download",
        action="store_true",
        help="Acquire the three selected archive members.",
    )

    args = parser.parse_args()

    if not CURL.is_file():
        raise FileNotFoundError(CURL)

    if not OUTPUT_DIR.is_dir():
        raise FileNotFoundError(OUTPUT_DIR)

    if args.download and REPORT_PATH.exists():
        raise FileExistsError(REPORT_PATH)

    started = time.perf_counter()

    print("=" * 65)
    print("WETD - DEDALE SELECTIVE REMOTE ACQUISITION")
    print("=" * 65)

    print(
        f"Remote archive size: {ARCHIVE_SIZE:,} bytes"
    )

    print(
        f"Maximum read budget: {MAX_TRANSFER_BYTES:,} bytes"
    )

    with (
        RemoteZipReader() as reader,
        zipfile.ZipFile(reader, "r") as archive,
    ):
        members = select_members(archive)

        print("\nREMOTE ZIP DIRECTORY: VERIFIED")

        print(
            f"Total archive members: "
            f"{len(archive.infolist()):,}"
        )

        print("\nSELECTED MEMBERS")

        for info in members:
            print(json.dumps({
                "archive_member": info.filename,
                "size_bytes": info.file_size,
                "zip_compressed_size": info.compress_size,
                "zip_crc32": f"{info.CRC:08x}",
            }, indent=2))

        if not args.download:
            print(
                f"\nRange requests: {reader.request_count}"
            )

            print(
                "Response bytes read: "
                f"{reader.downloaded_bytes:,}"
            )

            print(
                "\nINSPECTION COMPLETED - "
                "NO TELEMETRY MEMBERS SAVED"
            )

            return

        results = [
            acquire_member(archive, info)
            for info in members
        ]

        report = {
            "schema_version": 1,
            "project": "WETD",
            "phase": "14.6.3",
            "dataset": "DEDALE",
            "dataset_version": "3.0",
            "recorded_at_utc": datetime.now(
                UTC
            ).isoformat(),
            "dataset_doi": "10.57745/Y5JLDG",
            "dataverse_file_id": 717892,
            "archive_size_bytes": ARCHIVE_SIZE,
            "publisher_archive_md5": PUBLISHER_MD5,
            "publisher_archive_md5_verified": False,
            "ssl_verification_disabled": False,
            "http_range_headers_verified": True,
            "range_requests": reader.request_count,
            "response_bytes_read": reader.downloaded_bytes,
            "full_archive_downloaded": False,
            "selected_members": len(members),
            "verified_members": len(results),
            "all_selected_members_verified": (
                len(results) == len(TARGET_PREFIXES)
            ),
            "ground_truth_matching_validated": False,
            "approved_for_final_evaluation": False,
            "processing_seconds": round(
                time.perf_counter() - started,
                6,
            ),
            "files": results,
        }

        with REPORT_PATH.open(
            "x",
            encoding="utf-8",
        ) as file:
            json.dump(report, file, indent=2)
            file.write("\n")

        print("\nACQUISITION REPORT")

        print(json.dumps(report, indent=2))

        print(
            f"\nEvidence file: "
            f"{REPORT_PATH.relative_to(ROOT)}"
        )

        print(
            "SELECTIVE MEMBER ACQUISITION: PASSED"
        )


if __name__ == "__main__":
    main()