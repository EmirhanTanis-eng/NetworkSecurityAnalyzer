"""Persist each assessment and its related observations atomically."""

from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path
import sqlite3

from app.core.assessment import Assessment
from app.core.device_discovery import Device
from app.core.expected_network import compare_expected
from app.core.risk_engine import Severity
from app.core.scan_result import PortObservation, ScanResult
from app.core.security_analyzer import Finding, ReviewStatus

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, address TEXT,
    profile TEXT NOT NULL, started_at TEXT NOT NULL, duration REAL NOT NULL,
    status TEXT NOT NULL, reachable INTEGER NOT NULL, analyzed INTEGER NOT NULL,
    risk TEXT NOT NULL, other_states TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ports (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    port INTEGER NOT NULL, protocol TEXT NOT NULL, state TEXT NOT NULL,
    service TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL,
    extra_info TEXT NOT NULL, service_method TEXT NOT NULL, tunnel TEXT NOT NULL,
    PRIMARY KEY(scan_id, protocol, port)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    title TEXT NOT NULL, severity TEXT NOT NULL, port INTEGER NOT NULL,
    protocol TEXT NOT NULL, service TEXT NOT NULL, description TEXT NOT NULL,
    technical TEXT NOT NULL, evidence TEXT NOT NULL, recommendation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS scans_date ON scans(started_at DESC, id DESC);
"""


@dataclass(frozen=True)
class ScanSummary:
    id: int
    target: str
    started_at: datetime
    profile: str
    status: str
    risk: Severity
    analyzed: bool
    open_ports: int
    findings: int
    tcp_port: int | None = None
    simulated: bool = False


@dataclass(frozen=True)
class DashboardStats:
    scans: int
    open_ports: int
    risks: dict[Severity, int]
    recent: tuple[ScanSummary, ...]


class ScanRepository:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def _connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=1)) as database, database:
            database.row_factory = sqlite3.Row
            database.execute("PRAGMA foreign_keys = ON")
            if database.execute("PRAGMA user_version").fetchone()[0] < 4:
                self._migrate(database)
            database.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield database

    @staticmethod
    def _migrate(database: sqlite3.Connection) -> None:
        database.execute("BEGIN IMMEDIATE")
        version = database.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            for statement in SCHEMA.strip().rstrip(";").split(";"):
                database.execute(statement)
        if version < 2:
            database.execute("ALTER TABLE scans ADD COLUMN tcp_port INTEGER")
            database.execute(
                "ALTER TABLE findings ADD COLUMN review_status TEXT NOT NULL DEFAULT 'İncelenecek'"
            )
            database.execute("ALTER TABLE findings ADD COLUMN review_note TEXT NOT NULL DEFAULT ''")
        if version < 3:
            database.execute("""CREATE TABLE IF NOT EXISTS devices (
                address TEXT PRIMARY KEY, hostname TEXT NOT NULL,
                mac TEXT NOT NULL, vendor TEXT NOT NULL, last_seen TEXT NOT NULL,
                os_name TEXT NOT NULL, os_source TEXT NOT NULL
            )""")
        if version < 4:
            database.execute("ALTER TABLE scans ADD COLUMN expected_ports TEXT")
            database.execute("ALTER TABLE scans ADD COLUMN device_mac TEXT NOT NULL DEFAULT ''")
            database.execute("ALTER TABLE scans ADD COLUMN simulated INTEGER NOT NULL DEFAULT 0")
            database.execute("ALTER TABLE findings ADD COLUMN verification_evidence TEXT NOT NULL DEFAULT ''")
            database.execute("""CREATE TABLE device_expectations (
                address TEXT PRIMARY KEY REFERENCES devices(address) ON DELETE CASCADE,
                label TEXT NOT NULL DEFAULT '', ports TEXT
            )""")
            database.execute("""CREATE TABLE known_devices (
                address TEXT PRIMARY KEY, mac TEXT NOT NULL
            )""")
            database.execute("""CREATE TABLE inventory_reference (
                id INTEGER PRIMARY KEY CHECK (id = 1)
            )""")
            database.execute("PRAGMA user_version = 4")
        database.commit()

    def save(self, assessment: Assessment) -> int:
        result = assessment.result
        with self._connection(write=True) as database:
            expectation = database.execute(
                "SELECT ports FROM device_expectations WHERE address = ?",
                (result.address,),
            ).fetchone()
            device = database.execute("SELECT mac FROM devices WHERE address = ? AND last_seen <= ?",
                                      (result.address, assessment.started_at.isoformat())).fetchone()
            expected = expectation["ports"] if expectation else None
            cursor = database.execute(
                """INSERT INTO scans (target, address, profile, started_at, duration, status,
                   reachable, analyzed, risk, other_states, tcp_port, expected_ports, simulated, device_mac)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (result.target, result.address, assessment.profile, assessment.started_at.isoformat(),
                 assessment.duration, assessment.status, result.reachable, assessment.analyzed,
                 assessment.risk.value, json.dumps(result.other_states), assessment.tcp_port, expected,
                 assessment.simulated, device["mac"] if device else ""),
            )
            scan_id = cursor.lastrowid
            database.executemany(
                """INSERT INTO ports (scan_id, port, protocol, state, service, product, version,
                   extra_info, service_method, tunnel) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ((scan_id, p.port, p.protocol, p.state, p.service, p.product, p.version, p.extra_info,
                  p.service_method, p.tunnel) for p in result.ports),
            )
            database.executemany(
                """INSERT INTO findings (scan_id, title, severity, port, protocol, service,
                   description, technical, evidence, recommendation, review_status, review_note)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ((scan_id, f.title, f.severity.value, f.port, f.protocol, f.service, f.description,
                  f.technical, f.evidence, f.recommendation, f.review_status.value,
                  f.review_note) for f in assessment.findings),
            )
            if result.reachable and result.os_hint and result.address:
                database.execute(
                    """UPDATE devices SET os_name = ?, os_source = 'Servis yanıtı · Düşük'
                       WHERE address = ? AND os_source != 'Yerel sistem · Doğrudan'
                         AND last_seen <= ?""",
                    (result.os_hint, result.address, assessment.started_at.isoformat()),
                )
        return scan_id

    def save_devices(self, devices: tuple[Device, ...]) -> tuple[str, ...]:
        with self._connection(write=True) as database:
            known = self._inventory_reference(database)
            new_addresses = set()
            for device in devices:
                row = database.execute("SELECT * FROM devices WHERE address = ?",
                                       (device.address,)).fetchone()
                seen = device.last_seen.isoformat()
                if row is not None and row["last_seen"] > seen:
                    continue
                same_device = row is not None and (not device.mac or row["mac"] in ("", device.mac))
                if known is not None and _is_new_device(device, known):
                    new_addresses.add(device.address)
                if row is not None and not same_device:
                    database.execute("DELETE FROM device_expectations WHERE address = ?", (device.address,))
                database.execute(
                    """INSERT INTO devices (address, hostname, mac, vendor, last_seen, os_name, os_source)
                       VALUES (?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(address) DO UPDATE SET hostname=excluded.hostname,
                         mac=excluded.mac, vendor=excluded.vendor, last_seen=excluded.last_seen,
                         os_name=excluded.os_name, os_source=excluded.os_source""",
                    (device.address, device.hostname or (row["hostname"] if same_device else ""),
                     device.mac or (row["mac"] if same_device else ""),
                     device.vendor or (row["vendor"] if same_device else ""), seen,
                     device.os_name or (row["os_name"] if same_device else ""),
                     device.os_source or (row["os_source"] if same_device else "")),
                )

            return tuple(sorted(new_addresses))

    @staticmethod
    def _inventory_reference(database: sqlite3.Connection) -> dict[str, str] | None:
        if database.execute("SELECT 1 FROM inventory_reference").fetchone() is None:
            return None
        return {row["address"]: row["mac"] for row in database.execute("SELECT * FROM known_devices")}

    def new_inventory_addresses(self, devices: tuple[Device, ...]) -> set[str] | None:
        with self._connection() as database:
            known = self._inventory_reference(database)
        return {device.address for device in devices if _is_new_device(device, known)} if known is not None else None

    def has_inventory_reference(self) -> bool:
        with self._connection() as database:
            return database.execute("SELECT 1 FROM inventory_reference").fetchone() is not None

    def save_inventory_reference(self) -> int:
        with self._connection() as database:
            database.execute("INSERT OR IGNORE INTO inventory_reference VALUES (1)")
            database.execute("DELETE FROM known_devices")
            return database.execute(
                "INSERT INTO known_devices (address, mac) SELECT address, mac FROM devices"
            ).rowcount

    def list_device_expectations(self) -> dict[str, tuple[str, tuple[int, ...] | None]]:
        with self._connection() as database:
            return {
                row["address"]: (row["label"], None if row["ports"] is None else tuple(json.loads(row["ports"])))
                for row in database.execute("SELECT * FROM device_expectations")
            }

    def save_device_expectation(self, address: str, label: str, ports: tuple[int, ...] | None) -> None:
        label = label.strip()
        if len(label) > 80 or (ports is not None and any(not 1 <= port <= 65535 for port in ports)):
            raise ValueError("Etiket veya TCP portu geçersiz.")
        with self._connection() as database:
            database.execute(
                """INSERT INTO device_expectations (address, label, ports) VALUES (?, ?, ?)
                   ON CONFLICT(address) DO UPDATE SET label=excluded.label, ports=excluded.ports""",
                (address, label, None if ports is None else json.dumps(sorted(set(ports)))),
            )

    def list_devices(self) -> tuple[Device, ...]:
        with self._connection() as database:
            rows = database.execute("SELECT * FROM devices ORDER BY last_seen DESC, address")
            return tuple(Device(row["address"], row["hostname"], row["mac"], row["vendor"],
                                datetime.fromisoformat(row["last_seen"]), row["os_name"],
                                row["os_source"]) for row in rows)

    def get(self, scan_id: int) -> Assessment | None:
        with self._connection() as database:
            scan = database.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if scan is None:
                return None
            ports = database.execute(
                """SELECT port, protocol, state, service, product, version, extra_info,
                   service_method, tunnel FROM ports WHERE scan_id = ? ORDER BY port, protocol""",
                (scan_id,),
            )
            findings = database.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)
            )
            result = ScanResult(
                scan["target"], scan["address"], bool(scan["reachable"]),
                tuple(PortObservation(**dict(row)) for row in ports),
                tuple((state, count) for state, count in json.loads(scan["other_states"])),
            )
            ports_json = scan["expected_ports"]
            expected = compare_expected(result, tuple(json.loads(ports_json))) if ports_json is not None else None
            return Assessment(result, scan["profile"], datetime.fromisoformat(scan["started_at"]),
                              scan["duration"], bool(scan["analyzed"]),
                              tuple(_finding(row) for row in findings), scan_id, scan["tcp_port"], expected, bool(scan["simulated"]))

    def save_review(self, finding_id: int, status: ReviewStatus, note: str) -> int | None:
        note = note.strip()
        if len(note) > 2000:
            raise ValueError("İnceleme notu en fazla 2000 karakter olabilir.")
        with self._connection() as database:
            cursor = database.execute(
                """UPDATE findings SET review_status = ?, review_note = ?
                   WHERE id = ?""", (status.value, note, finding_id),
            )
            if not cursor.rowcount:
                return None
            return database.execute("SELECT scan_id FROM findings WHERE id = ?",
                                    (finding_id,)).fetchone()["scan_id"]

    def verify_finding(self, finding_id: int, note: str) -> tuple[int, str] | None:
        if len(note.strip()) > 2000:
            raise ValueError("İnceleme notu en fazla 2000 karakter olabilir.")
        with self._connection(write=True) as database:
            origin = database.execute(
                """SELECT f.scan_id, f.port, f.protocol, s.address, s.started_at, s.device_mac, s.simulated
                   FROM findings f JOIN scans s ON s.id = f.scan_id WHERE f.id = ?""",
                (finding_id,),
            ).fetchone()
            if origin is None:
                return None
            if not origin["address"]:
                raise ValueError("İlk kaydın doğrulanmış hedef IP adresi yok.")
            evidence = database.execute(
                """SELECT s.id, s.started_at, p.state, p.service, s.device_mac
                   FROM scans s JOIN ports p ON s.id = p.scan_id
                   WHERE s.address = ? AND s.reachable = 1 AND s.simulated = ?
                   AND (julianday(s.started_at) > julianday(?) OR
                        (julianday(s.started_at) = julianday(?) AND s.id > ?))
                   AND p.port = ? AND p.protocol = ?
                   ORDER BY julianday(s.started_at) DESC, s.id DESC LIMIT 1""",
                (origin["address"], origin["simulated"], origin["started_at"], origin["started_at"],
                 origin["scan_id"], origin["port"], origin["protocol"]),
            ).fetchone()
            if evidence is None:
                raise ValueError("Aynı IP ve port için daha yeni, portu tek tek listeleyen bir tarama gerekli.")
            if origin["device_mac"] and evidence["device_mac"] and origin["device_mac"] != evidence["device_mac"]:
                raise ValueError("Aynı IP’deki MAC adresi değişmiş. Yeni kayıt başka bir cihaza ait olabilir.")
            state = evidence["state"]
            verified = state == "closed"
            proof = (f"Kayıt #{evidence['id']} · {evidence['started_at']} · {origin['address']} · "
                     f"{origin['port']}/{origin['protocol']} · {state} · {evidence['service']}")
            if verified:
                proof += " · Portun kapalı olduğu gözlendi."
            else:
                proof += " · Düzeltme doğrulanamadı."
            status = ReviewStatus.RESOLVED if verified else ReviewStatus.PENDING
            database.execute(
                """UPDATE findings SET review_status = ?, review_note = ?, verification_evidence = ?
                   WHERE id = ?""", (status.value, note.strip(), proof, finding_id),
            )
            return origin["scan_id"], proof

    def delete(self, scan_id: int) -> bool:
        with self._connection() as database:
            return bool(database.execute("DELETE FROM scans WHERE id = ?", (scan_id,)).rowcount)

    def list_scans(self, limit: int = -1, *, device_address: str | None = None) -> tuple[ScanSummary, ...]:
        with self._connection() as database:
            return self._list_scans(database, limit, device_address)

    @staticmethod
    def _list_scans(database: sqlite3.Connection, limit: int,
                    device_address: str | None = None) -> tuple[ScanSummary, ...]:
        rows = database.execute(
            """SELECT s.*, (SELECT COUNT(*) FROM ports p
                   WHERE p.scan_id = s.id AND p.state = 'open') AS open_ports,
                   (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS finding_count
               FROM scans s
               WHERE ? IS NULL OR s.address = ? OR (s.address IS NULL AND s.target = ?)
               ORDER BY started_at DESC, id DESC LIMIT ?""",
            (device_address, device_address, device_address, limit),
        )
        return tuple(ScanSummary(row["id"], row["target"], datetime.fromisoformat(row["started_at"]),
                                 row["profile"], row["status"], Severity(row["risk"]),
                                 bool(row["analyzed"]), row["open_ports"], row["finding_count"],
                                 row["tcp_port"], bool(row["simulated"]))
                     for row in rows)

    def list_findings(self, *, device_address: str | None = None) -> tuple[tuple[str, Finding], ...]:
        with self._connection() as database:
            rows = database.execute(
                """SELECT s.target, f.* FROM findings f JOIN scans s ON s.id = f.scan_id
                   WHERE ? IS NULL OR s.address = ? OR (s.address IS NULL AND s.target = ?)
                   ORDER BY s.started_at DESC, f.id""",
                (device_address, device_address, device_address),
            )
            return tuple((row["target"], _finding(row)) for row in rows)

    def statistics(self) -> DashboardStats:
        with self._connection() as database:
            scans = database.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            open_ports = database.execute("SELECT COUNT(*) FROM ports WHERE state = 'open'").fetchone()[0]
            risks = {Severity(row[0]): row[1] for row in
                     database.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity")}
            return DashboardStats(scans, open_ports, risks, self._list_scans(database, 5))


def _is_new_device(device: Device, known: dict[str, str]) -> bool:
    mac = known.get(device.address)
    return mac is None or bool(mac and device.mac and device.mac != mac)


def _finding(row: sqlite3.Row) -> Finding:
    return Finding(row["title"], Severity(row["severity"]), row["port"], row["protocol"],
                   row["service"], row["description"], row["technical"], row["evidence"],
                   row["recommendation"], id=row["id"],
                   review_status=ReviewStatus(row["review_status"]), review_note=row["review_note"],
                   verification_evidence=row["verification_evidence"])
