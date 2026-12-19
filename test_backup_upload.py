#!/usr/bin/env python3
"""Round-trip encryption, split, rejoin, and decrypt tests for backup_to_telegram.py."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

import backup_to_telegram as bt


class TestBackupToTelegram(unittest.TestCase):
    def test_encrypt_and_decrypt_single_file_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src = tmp / "sample.tar.gz"
            original_data = b"mances-pc-secret-config-data-" * 5000
            src.write_bytes(original_data)

            enc = tmp / "sample.tar.gz.enc"
            dec = tmp / "sample.dec.tar.gz"
            pw = "TestStrongPassphrase123456!"

            bt.encrypt_file_aes256(src, enc, pw)
            self.assertNotEqual(enc.read_bytes(), original_data)

            # Decrypt with standard openssl CLI command documented in RESTORE-TELEGRAM.md
            proc = subprocess.run(
                [
                    "openssl",
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    "200000",
                    "-in",
                    str(enc),
                    "-out",
                    str(dec),
                    "-pass",
                    f"pass:{pw}",
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
            self.assertEqual(dec.read_bytes(), original_data)

    def test_dir_archive_encrypt_split_rejoin_decrypt_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            snap_dir = tmp / "2026-12-18_030001"
            (snap_dir / "pg").mkdir(parents=True)
            # Create ~2.5 MB of pseudo-random incompressible data so 1 MB split creates 3 parts
            payload = bytes((i * 37 + 13) % 256 for i in range(2_600_000))
            (snap_dir / "pg" / "immich.sql.gz").write_bytes(payload)
            (snap_dir / "manifest.sha256").write_text("ok\n", encoding="utf-8")

            enc = tmp / "mances-db-2026-12-18.tar.enc"
            pw = "AnotherStrongPass987654!"
            bt.archive_and_encrypt_dir_aes256(snap_dir, enc, pw)
            expected_sha = bt.sha256_file(enc)

            # Split into 1 MB chunks to exercise multi-part split
            parts = bt.split_file_if_needed(enc, max_chunk_mb=1)
            self.assertGreaterEqual(len(parts), 3)
            self.assertTrue(parts[0].name.endswith(".part00"))
            self.assertTrue(parts[1].name.endswith(".part01"))

            # Rejoin parts
            rejoined = tmp / "rejoined.tar.enc"
            with open(rejoined, "wb") as out_fh:
                for p in parts:
                    out_fh.write(p.read_bytes())
            self.assertEqual(bt.sha256_file(rejoined), expected_sha)

            # Decrypt & extract tar
            dec_tar = tmp / "rejoined.tar"
            proc = subprocess.run(
                [
                    "openssl",
                    "enc",
                    "-d",
                    "-aes-256-cbc",
                    "-pbkdf2",
                    "-iter",
                    "200000",
                    "-in",
                    str(rejoined),
                    "-out",
                    str(dec_tar),
                    "-pass",
                    f"pass:{pw}",
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))

            extract_dir = tmp / "restored"
            extract_dir.mkdir()
            proc2 = subprocess.run(
                ["tar", "-xf", str(dec_tar), "-C", str(extract_dir)],
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr.decode(errors="replace"))
            restored_file = extract_dir / "2026-12-18_030001" / "pg" / "immich.sql.gz"
            self.assertTrue(restored_file.is_file())
            self.assertEqual(restored_file.read_bytes(), payload)


if __name__ == "__main__":
    unittest.main()
