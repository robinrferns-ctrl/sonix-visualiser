#!/usr/bin/env python3
"""Verify the OTA chunk manifests inside a HiBy .upt before publishing it."""

import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_upt.py firmware.upt")

    upt = Path(sys.argv[1])
    if not upt.is_file() or upt.stat().st_size == 0:
        raise SystemExit(f"ERROR: missing or empty firmware: {upt}")

    with tempfile.TemporaryDirectory(prefix="verify-upt-") as temp:
        subprocess.run(
            ["7z", "x", str(upt.resolve()), f"-o{temp}", "-y"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        update_files = list(Path(temp).rglob("ota_update.in"))
        if len(update_files) != 1:
            raise SystemExit(
                f"ERROR: expected one ota_update.in, found {len(update_files)}"
            )

        ota_dir = update_files[0].parent
        images = []
        current = {}
        lines = update_files[0].read_text(errors="replace").splitlines() + [""]
        for raw in lines:
            line = raw.strip()
            if line.startswith("img_type="):
                if current:
                    images.append(current)
                current = {"img_type": line.split("=", 1)[1]}
            elif "=" in line and current:
                key, value = line.split("=", 1)
                current[key] = value
            elif not line and current:
                images.append(current)
                current = {}

        checked = 0
        for image in images:
            name = image.get("img_name", "")
            whole_md5 = image.get("img_md5", "").lower()
            try:
                expected_size = int(image["img_size"])
            except (KeyError, ValueError):
                raise SystemExit(f"ERROR: invalid OTA size for {name!r}")

            if not name or not re.fullmatch(r"[0-9a-f]{32}", whole_md5):
                raise SystemExit(f"ERROR: invalid OTA image record: {image}")

            chunk_re = re.compile(
                rf"^{re.escape(name)}\.(\d{{4}})\.([0-9a-f]{{32}})$"
            )
            chunks = []
            for path in ota_dir.iterdir():
                match = chunk_re.fullmatch(path.name)
                if match:
                    chunks.append((int(match.group(1)), match.group(2), path))
            chunks.sort(key=lambda item: item[0])
            if not chunks or [c[0] for c in chunks] != list(range(len(chunks))):
                raise SystemExit(f"ERROR: missing or non-sequential chunks for {name}")

            manifest = ota_dir / f"ota_md5_{name}.{whole_md5}"
            if not manifest.is_file():
                raise SystemExit(f"ERROR: missing chunk manifest {manifest.name}")
            listed_hashes = manifest.read_text().splitlines()
            if len(listed_hashes) != len(chunks):
                raise SystemExit(
                    f"ERROR: {name}: manifest has {len(listed_hashes)} hashes "
                    f"for {len(chunks)} chunks"
                )

            prior_md5 = whole_md5
            full_hash = hashlib.md5()
            total_size = 0
            for index, (_, filename_md5, path) in enumerate(chunks):
                if filename_md5 != prior_md5:
                    raise SystemExit(f"ERROR: broken filename hash chain at {path.name}")
                data = path.read_bytes()
                chunk_md5 = hashlib.md5(data).hexdigest()
                if chunk_md5 != listed_hashes[index].strip().lower():
                    raise SystemExit(f"ERROR: manifest MD5 mismatch at {path.name}")
                full_hash.update(data)
                total_size += len(data)
                prior_md5 = chunk_md5

            if full_hash.hexdigest() != whole_md5:
                raise SystemExit(f"ERROR: reconstructed MD5 mismatch for {name}")
            if total_size != expected_size:
                raise SystemExit(
                    f"ERROR: {name}: reconstructed size {total_size} != "
                    f"ota_update.in size {expected_size}"
                )
            print(
                f"OK: {name}: {len(chunks)} chunks, {total_size} bytes, "
                f"MD5 {whole_md5}"
            )
            checked += 1

        if checked < 2:
            raise SystemExit(f"ERROR: expected kernel and rootfs; verified {checked} image(s)")
        print(f"Verified {checked} images in {upt.name} ({upt.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

