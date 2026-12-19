#!/usr/bin/env python3
"""Unit tests for Server Guardian Monitor."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import monitor


def make_cfg(log_path: Path | None = None) -> dict:
    return {
        "bot_token": "",
        "chat_id": "123456789",
        "hostname": "test-server",
        "cpu_threshold": 90.0,
        "ram_threshold": 90.0,
        "swap_threshold": 90.0,
        "disk_threshold": 90.0,
        "recovery_threshold": 80.0,
        "resource_cooldown_sec": 900,
        "bruteforce_max_fails": 5,
        "bruteforce_window_sec": 60,
        "bruteforce_cooldown_sec": 600,
        "success_after_fail_window_sec": 900,
        "auth_log_path": log_path or Path("/var/log/auth.log"),
        "state_path": Path("/tmp/test-state.json"),
        "cpu_sample_sec": 0.2,
        "healthchecks_url": "",
        "trusted_ssh_cidrs": ["100.64.0.0/10", "127.0.0.0/8", "::1/128"],
        "alert_foreign_ssh": True,
        "backup_max_age_hours": 26.0,
        "db_backup_dir": Path("/tmp/no-db-backup"),
        "cfg_backup_dir": Path("/tmp/no-cfg-backup"),
    }


def make_auth_state() -> dict:
    return {
        "inode": 1,
        "offset": 0,
        "recent_fails": [],
        "last_bruteforce_ts": 0.0,
        "ip_cooldowns": {},
        "global_bruteforce_cooldown_ts": 0.0,
    }


class TestMonitorSSH(unittest.TestCase):
    def test_parse_ubuntu_iso_lines(self) -> None:
        fail_line = (
            "2026-12-17T09:27:01.473002+08:00 test-server sshd[654819]: "
            "Failed password for sysadmin from 10.0.20.2 port 42562 ssh2"
        )
        ev = monitor.parse_sshd_line(fail_line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["type"], "failed")
        self.assertEqual(ev["user"], "sysadmin")
        self.assertEqual(ev["ip"], "10.0.20.2")

        acc_line = (
            "2026-12-17T11:08:27.308124+08:00 test-server sshd[831050]: "
            "Accepted publickey for sysadmin from 100.64.0.50 port 52238 ssh2: ED25519 SHA256:abc"
        )
        ev2 = monitor.parse_sshd_line(acc_line)
        self.assertIsNotNone(ev2)
        self.assertEqual(ev2["type"], "accepted")
        self.assertEqual(ev2["method"], "publickey")
        self.assertEqual(ev2["ip"], "100.64.0.50")

    def test_five_fails_no_alert_six_fails_triggers(self) -> None:
        cfg = make_cfg()
        state = make_auth_state()
        base_ts = 1797470000.0

        # 5 fails within 40s -> should NOT alert (rule: > 5)
        five = [
            {
                "type": "failed",
                "subtype": "failed_password",
                "ts": base_ts + i * 5,
                "pid": str(1000 + i),
                "user": "root",
                "ip": "203.0.113.10",
                "port": "50000",
            }
            for i in range(5)
        ]
        alerts = monitor.analyze_auth_events(five, state, cfg, now_ts=base_ts + 25)
        self.assertEqual(alerts, [])

        # 6th fail within 60s -> MUST alert brute-force
        sixth = [
            {
                "type": "failed",
                "subtype": "failed_password",
                "ts": base_ts + 30,
                "pid": "1006",
                "user": "sysadmin",
                "ip": "203.0.113.10",
                "port": "50001",
            }
        ]
        alerts = monitor.analyze_auth_events(sixth, state, cfg, now_ts=base_ts + 31)
        self.assertEqual(len(alerts), 1)
        self.assertIn("ALERT SSH BRUTE-FORCE", alerts[0])
        self.assertIn("203.0.113.10", alerts[0])
        self.assertIn("6x dalam", alerts[0])

    def test_invalid_user_not_double_counted(self) -> None:
        cfg = make_cfg()
        state = make_auth_state()
        base_ts = 1797470000.0
        # 3 attempts each producing both "Invalid user" and "Failed password" on same PID
        events = []
        for i in range(3):
            events.append(
                {
                    "type": "failed",
                    "subtype": "invalid_user",
                    "ts": base_ts + i * 5,
                    "pid": str(2000 + i),
                    "user": "admin",
                    "ip": "198.51.100.5",
                    "port": "44444",
                }
            )
            events.append(
                {
                    "type": "failed",
                    "subtype": "failed_password",
                    "ts": base_ts + i * 5 + 0.5,
                    "pid": str(2000 + i),
                    "user": "admin",
                    "ip": "198.51.100.5",
                    "port": "44444",
                }
            )
        alerts = monitor.analyze_auth_events(events, state, cfg, now_ts=base_ts + 20)
        self.assertEqual(alerts, [])
        self.assertEqual(len(state["recent_fails"]), 3)

    def test_bruteforce_followed_by_sudden_success_critical(self) -> None:
        cfg = make_cfg()
        state = make_auth_state()
        base_ts = 1797470000.0
        events = [
            {
                "type": "failed",
                "subtype": "failed_password",
                "ts": base_ts + i * 4,
                "pid": str(3000 + i),
                "user": "sysadmin",
                "ip": "203.0.113.99",
                "port": str(41000 + i),
            }
            for i in range(6)
        ]
        events.append(
            {
                "type": "accepted",
                "ts": base_ts + 30,
                "pid": "3099",
                "method": "password",
                "user": "sysadmin",
                "ip": "203.0.113.99",
                "port": "41099",
            }
        )
        alerts = monitor.analyze_auth_events(events, state, cfg, now_ts=base_ts + 31)
        self.assertEqual(len(alerts), 2)  # 1 brute-force + 1 critical compromise
        self.assertIn("CRITICAL: BRUTE-FORCE BERHASIL LOGIN", alerts[1])
        self.assertIn("203.0.113.99", alerts[1])

    def test_clean_normal_login_no_alert(self) -> None:
        cfg = make_cfg()
        state = make_auth_state()
        base_ts = 1797470000.0
        events = [
            {
                "type": "accepted",
                "ts": base_ts,
                "pid": "9001",
                "method": "publickey",
                "user": "sysadmin",
                "ip": "100.64.0.50",
                "port": "52238",
            }
        ]
        alerts = monitor.analyze_auth_events(events, state, cfg, now_ts=base_ts + 1)
        self.assertEqual(alerts, [])

    def test_foreign_non_tailscale_ssh_login_alerts(self) -> None:
        cfg = make_cfg()
        state = make_auth_state()
        base_ts = 1797470000.0
        events = [
            {
                "type": "accepted",
                "ts": base_ts,
                "pid": "9002",
                "method": "publickey",
                "user": "sysadmin",
                "ip": "198.51.100.50",
                "port": "51244",
            }
        ]
        alerts = monitor.analyze_auth_events(events, state, cfg, now_ts=base_ts + 1)
        self.assertEqual(len(alerts), 1)
        self.assertIn("ALERT LOGIN SSH (IP ASING)", alerts[0])
        self.assertIn("198.51.100.50", alerts[0])

    def test_distributed_bruteforce_and_login_wave(self) -> None:
        cfg = make_cfg()
        state = make_auth_state()
        base_ts = 1797470000.0
        events = [
            {
                "type": "failed",
                "subtype": "failed_password",
                "ts": base_ts + i * 3,
                "pid": str(4000 + i),
                "user": "sysadmin",
                "ip": f"10.0.{i}.2",
                "port": "51000",
            }
            for i in range(6)
        ]
        alerts = monitor.analyze_auth_events(events, state, cfg, now_ts=base_ts + 20)
        self.assertEqual(len(alerts), 1)
        self.assertIn("MULTI-IP", alerts[0])

        # Sudden login from another IP 2 minutes later during/after wave
        acc = [
            {
                "type": "accepted",
                "ts": base_ts + 120,
                "pid": "4999",
                "method": "password",
                "user": "sysadmin",
                "ip": "10.0.99.9",
                "port": "52000",
            }
        ]
        alerts2 = monitor.analyze_auth_events(acc, state, cfg, now_ts=base_ts + 121)
        self.assertEqual(len(alerts2), 1)
        self.assertIn("GELOMBANG BRUTE-FORCE", alerts2[0])

    def test_incremental_file_reader_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "auth.log"
            log_file.write_text("old line\n", encoding="utf-8")
            cfg = make_cfg(log_file)
            state = monitor.load_state(Path(tmpdir) / "state.json")

            # First run initializes at EOF without alerting
            alerts = monitor.check_ssh_auth(cfg, state, dry_run=False)
            self.assertEqual(alerts, [])
            self.assertEqual(state["auth"]["offset"], len("old line\n"))

            # Append 6 failed attempts + 1 success
            now = monitor.datetime.now().astimezone()
            lines = []
            for i in range(6):
                ts_str = now.isoformat()
                lines.append(
                    f"{ts_str} test-server sshd[{7000+i}]: Failed password for sysadmin from 192.0.2.55 port 4000{i} ssh2\n"
                )
            lines.append(
                f"{now.isoformat()} test-server sshd[7999]: Accepted password for sysadmin from 192.0.2.55 port 40999 ssh2\n"
            )
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.writelines(lines)

            alerts2 = monitor.check_ssh_auth(cfg, state, dry_run=False)
            self.assertEqual(len(alerts2), 2)
            self.assertIn("ALERT SSH BRUTE-FORCE", alerts2[0])
            self.assertIn("CRITICAL: BRUTE-FORCE BERHASIL LOGIN", alerts2[1])


class TestMonitorResource(unittest.TestCase):
    def test_format_resource_alert_with_diagnosis(self) -> None:
        msg = monitor.format_resource_alert(
            hostname="test-server",
            cpu_pct=96.5,
            mem={
                "total_gib": 7.7,
                "used_gib": 7.1,
                "avail_gib": 0.6,
                "used_pct": 92.2,
                "swap_total_gib": 8.2,
                "swap_used_gib": 5.8,
                "swap_pct": 70.7,
            },
            disks=[{"mount": "/", "used_gb": 131.0, "total_gb": 362.0, "free_gb": 214.0, "used_pct": 38.0}],
            loadavg=(14.2, 9.5, 6.1),
            cpu_triggered=True,
            ram_triggered=True,
            disk_alerts=[],
            top_cpu_procs=[
                {"pid": "123", "user": "root", "cpu": 340.0, "mem": 12.0, "rss_mib": 950.0, "comm": "python3", "args": "ml"}
            ],
            top_mem_procs=[
                {"pid": "456", "user": "10000", "cpu": 25.0, "mem": 28.5, "rss_mib": 2200.0, "comm": "hermes", "args": "hermes"}
            ],
            docker_stats=[
                {"name": "immich-machine-learning", "cpu_pct": 335.0, "mem_usage": "950MiB / 7.7GiB", "mem_pct": 12.1},
                {"name": "hermes", "cpu_pct": 25.0, "mem_usage": "2.2GiB / 7.7GiB", "mem_pct": 28.5},
            ],
        )
        self.assertIn("ALERT CPU + RAM", msg)
        self.assertIn("96.5%", msg)
        self.assertIn("92.2%", msg)
        self.assertIn("immich-machine-learning", msg)
        self.assertIn("hermes", msg)
        self.assertIn("Penyebab Utama", msg)
        self.assertIn("risiko OOM", msg)

    def test_independent_or_triggers_ram_only_and_disk_only(self) -> None:
        cfg = make_cfg()
        state = monitor.load_state(Path("/tmp/nonexistent-state-file-for-test.json"))
        normal_disks = [
            {"mount": "/", "used_gb": 130.0, "total_gb": 362.0, "free_gb": 232.0, "used_pct": 36.0},
            {"mount": "/home", "used_gb": 40.0, "total_gb": 97.0, "free_gb": 57.0, "used_pct": 41.0},
        ]
        ram_high_mem = {
            "total_gib": 7.7,
            "used_gib": 7.0,
            "avail_gib": 0.7,
            "used_pct": 91.0,
            "swap_total_gib": 8.2,
            "swap_used_gib": 3.0,
            "swap_pct": 36.5,
        }
        with (
            mock.patch.object(monitor, "measure_cpu_percent", return_value=12.0),
            mock.patch.object(monitor, "measure_memory", return_value=ram_high_mem),
            mock.patch.object(monitor, "measure_disks", return_value=normal_disks),
            mock.patch.object(monitor, "get_load_average", return_value=(1.0, 1.0, 1.0)),
            mock.patch.object(
                monitor,
                "get_top_processes",
                return_value=[{"pid": "10", "user": "root", "cpu": 2.0, "mem": 40.0, "rss_mib": 3100.0, "comm": "java", "args": "java"}],
            ),
            mock.patch.object(monitor, "get_docker_stats", return_value=[]),
            mock.patch.object(monitor, "get_problem_containers", return_value=[]),
            mock.patch.object(monitor, "send_telegram", return_value=True),
        ):
            msgs = monitor.check_resources(cfg, state, dry_run=False)
            self.assertEqual(len(msgs), 1)
            self.assertIn("ALERT RAM", msgs[0])
            self.assertIn("91.0%", msgs[0])
            self.assertNotIn("Top 5 Proses OS (CPU)", msgs[0])
            self.assertTrue(state["resource"]["ram_alert_active"])
            self.assertFalse(state["resource"]["cpu_alert_active"])

        # Now Disk-only >= 90% while CPU & RAM are low
        state2 = monitor.load_state(Path("/tmp/nonexistent-state-file-for-test.json"))
        full_disks = [
            {"mount": "/", "used_gb": 330.0, "total_gb": 362.0, "free_gb": 32.0, "used_pct": 91.2},
        ]
        normal_mem = {
            "total_gib": 7.7,
            "used_gib": 3.5,
            "avail_gib": 4.2,
            "used_pct": 45.0,
            "swap_total_gib": 8.2,
            "swap_used_gib": 1.0,
            "swap_pct": 12.0,
        }
        with (
            mock.patch.object(monitor, "measure_cpu_percent", return_value=10.0),
            mock.patch.object(monitor, "measure_memory", return_value=normal_mem),
            mock.patch.object(monitor, "measure_disks", return_value=full_disks),
            mock.patch.object(monitor, "get_load_average", return_value=(0.5, 0.5, 0.5)),
            mock.patch.object(monitor, "get_top_disk_consumers", return_value=[("120.5G", "AppData/big-bear-immich")]),
            mock.patch.object(monitor, "get_docker_disk_summary", return_value=[("Images", "27GB", "3GB")]),
            mock.patch.object(monitor, "get_problem_containers", return_value=[{"name": "immich-server", "status": "Up 2h (unhealthy)"}]),
            mock.patch.object(monitor, "send_telegram", return_value=True),
        ):
            msgs2 = monitor.check_resources(cfg, state2, dry_run=False)
            self.assertEqual(len(msgs2), 2)  # 1 disk alert + 1 unhealthy docker alert
            self.assertIn("ALERT STORAGE", msgs2[0])
            self.assertIn("91.2%", msgs2[0])
            self.assertIn("big-bear-immich", msgs2[0])
            self.assertNotIn("Top 5 Proses OS", msgs2[0])
            self.assertIn("ALERT DOCKER BERMASALAH", msgs2[1])
            self.assertIn("immich-server", msgs2[1])

    def test_format_boot_alert(self) -> None:
        msg = monitor.format_boot_alert(
            hostname="test-server",
            boot_str="17 Dec 14:49:25 WITA",
            uptime_str="0m 47s",
            cpu_pct=12.4,
            mem={"total_gib": 7.7, "used_gib": 3.8, "avail_gib": 3.9, "used_pct": 49.4, "swap_total_gib": 8.2, "swap_used_gib": 0.0, "swap_pct": 0.0},
            disks=[{"mount": "/", "used_gb": 130.0, "total_gb": 362.0, "free_gb": 232.0, "used_pct": 36.0}],
            loadavg=(1.1, 0.8, 0.4),
            docker_running=38,
            docker_total=39,
            docker_issues=["hermes (exited)"],
        )
        self.assertIn("SERVER BARU SAJA BOOT / RESTART", msg)
        self.assertIn("38/39 running", msg)
        self.assertIn("hermes (exited)", msg)
        self.assertIn("Monitoring otomatis sudah kembali aktif", msg)

    def test_backup_inspector_ok_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            db_dir = root / "databases"
            snap = db_dir / "snapshots" / "2026-12-17_030001"
            snap.mkdir(parents=True)
            (snap / "immich.sql.gz").write_bytes(b"x" * (2 * 1024 * 1024))
            (db_dir / "logs").mkdir(parents=True)
            (db_dir / "logs" / "backup.log").write_text(
                "[2026-12-17T03:01:00+08:00] Backup finished | Size: 2M | Files: 1 | Errors: 0\n",
                encoding="utf-8",
            )
            cfg_daily = root / "daily"
            cfg_daily.mkdir(parents=True)
            (cfg_daily / "mances-backup-2026-12-17_033001.tar.gz").write_bytes(b"y" * (2 * 1024 * 1024))

            cfg = make_cfg()
            cfg["db_backup_dir"] = db_dir
            cfg["cfg_backup_dir"] = root

            res_ok = monitor.inspect_backups(cfg)
            self.assertTrue(res_ok["ok"])
            self.assertEqual(res_ok["issues"], [])

            # Inject an error count in DB backup log -> must fail!
            (db_dir / "logs" / "backup.log").write_text(
                "[2026-12-17T03:01:00+08:00] Backup finished | Size: 2M | Files: 1 | Errors: 2\n",
                encoding="utf-8",
            )
            res_err = monitor.inspect_backups(cfg)
            self.assertFalse(res_err["ok"])
            msg = monitor.format_backup_alert("test-server", res_err)
            self.assertIn("ALERT BACKUP HARIAN GAGAL", msg)
            self.assertIn("2 error", msg)

    def test_format_weekly_digest(self) -> None:
        msg = monitor.format_weekly_digest(
            hostname="test-server",
            uptime_str="120d 18h 10m",
            cpu_pct=15.0,
            mem={"total_gib": 7.7, "used_gib": 4.0, "avail_gib": 3.7, "used_pct": 52.0, "swap_total_gib": 8.2, "swap_used_gib": 3.8, "swap_pct": 46.3},
            disks=[{"mount": "/", "used_gb": 130.0, "total_gb": 362.0, "free_gb": 232.0, "used_pct": 36.0}],
            loadavg=(1.2, 1.4, 1.5),
            docker_running=39,
            docker_total=39,
            docker_issues=[],
            docker_disk=[("Images", "27GB", "3.3GB")],
            backup_report={"ok": True, "db": {"size": "118.0M"}, "cfg": {"size": "15.0M"}, "issues": []},
            ssh_stats={"failed": 3, "unique_fail_ips": 3, "accepted": 12},
            hc_enabled=True,
        )
        self.assertIn("RINGKASAN MINGGUAN SERVER", msg)
        self.assertIn("39/39 up", msg)
        self.assertIn("Heartbeat : Aktif", msg)


if __name__ == "__main__":
    unittest.main()
