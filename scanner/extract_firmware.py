#!/usr/bin/env python3
"""
Automated Firmware Extraction Engine using Binwalk.
Carves embedded filesystems (SquashFS, JFFS2, CPIO, etc.) from raw binary images.
"""

import hashlib
import json
import logging
import os
import shutil
import subprocess
import sys



logger = logging.getLogger("Binwalk-Extractor")
logger.setLevel(logging.INFO)

def compute_sha256(file_path: str) -> str:
    """Computes the SHA-256 hex digest of the input firmware image."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()


def extract_firmware_image(
    firmware_path: str,
    output_dir: str,
) -> dict:
    """
    Executes the Binwalk CLI to extract embedded filesystems and writes a manifest.
    """
    #src = Path(firmware_path)
    if not os.path.exists(firmware_path):
        raise FileNotFoundError(f"Firmware binary image not found: {firmware_path}")

    binwalk_path = shutil.which("binwalk")
    if not binwalk_path:
        raise RuntimeError("Binwalk binary not found in PATH.")

    dest = Path(output_dir)
    dest.mkdir(parents=True, exist_ok=True)

    file_hash = compute_sha256(str(src))
    logger.info(
        "Extracting firmware image: %s (SHA-256: %s)",
        src,
        file_hash[:12],
    )

    cmd = [
        binwalk_path,
        "--extract",
        "--matryoshka",
        "--directory",
        str(dest),
        str(src),
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        logger.error("Binwalk timed out after %s seconds", timeout_sec)
        raise RuntimeError(f"Firmware extraction timed out after {timeout_sec}s") from exc

    extracted_files = [
        str(p.relative_to(dest))
        for p in dest.rglob("*")
        if p.is_file()
    ]

    manifest = {
        "source_image": str(src),
        "sha256": file_hash,
        "output_dir": str(dest),
        "return_code": proc.returncode,
        "extracted_file_count": len(extracted_files),
        "stdout_tail": "\n".join(proc.stdout.splitlines()[-50:]),
        "stderr_tail": "\n".join(proc.stderr.splitlines()[-50:]),
    }

    manifest_path = dest / "extraction_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    if proc.returncode != 0:
        logger.warning(
            "Binwalk exited with status %d; partial carve results may exist in %s",
            proc.returncode,
            dest,
        )

    return manifest



if __name__ == "__main__":
    raise SystemExit(main())
