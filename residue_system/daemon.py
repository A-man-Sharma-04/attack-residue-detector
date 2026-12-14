#!/usr/bin/env python3
"""Continuous detection engine.

Spec: ``Spec.SCAN_INTERVAL_SECONDS = 60`` - the system must scan every 60
seconds, not only when an operator types a command. Until now that constant
was declared and referenced nowhere, so detection was entirely on-demand.

Design decisions worth stating, because they are not obvious:

1. **Alert on change, not on every tick.** A residue that persists for an hour
   is one incident, not 60. The engine keeps a signature of the current finding
   set and only raises an alert when that signature changes. Otherwise the
   operator learns to ignore the output, which is the classic way a detector
   dies.

2. **Clearing is also an event.** When the signature goes from "3 residues" to
   "0", that is how containment or a reverted baseline is confirmed. Silence
   would be indistinguishable from a stalled engine.

3. **Never die on a transient error.** A single unreadable file or a malformed
   audit line must not kill a 24/7 loop; the failure is recorded and the next
   cycle retries.

4. **Cheap.** One cycle shells out to ``ss``/``systemctl`` and walks a few
   watched paths. Duration is measured and reported so the cost on a small
   instance is visible rather than assumed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import sys
import time
from typing import Any

if __package__ in (None, ""):  # allow running the file directly
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from residue_system.baseline import engine as baseline_mod
from residue_system.collectors import state as collectors
from residue_system.core.statemodel import Spec
from residue_system.evidence import auditlog_source
from residue_system.evidence import nginx_access
from residue_system.forensic import correlator as forensic
from residue_system.residue import detector

AUDIT_LOG = os.environ.get("RESIDUE_AUDIT_LOG", "/var/log/audit/audit.log")
ACCESS_LOG = os.environ.get("RESIDUE_ACCESS_LOG",
                            "/var/log/nginx/college.access.log")
ARTIFACT_DIR = os.environ.get("RESIDUE_ARTIFACT_DIR",
                              "/var/lib/residue-system/artifacts")
STATUS_FILE = os.environ.get("RESIDUE_STATUS_FILE",
                             "/var/lib/residue-system/daemon-status.json")

# How often the loop re-checks its stop flag while sleeping. Keeps SIGTERM
# responsive without a wakeup every second.
_SLEEP_SLICE = 1.0

# --------------------------------------------------------------------------
# pure logic (unit-testable, no I/O)
# --------------------------------------------------------------------------

def actionable(residues) -> list:
    """Residues that represent an unexplained change (not authorised)."""
    return [r for r in residues if not r.authorized]


def debounce_transient_ports(residues, prev_ports: set[int]) -> list:
    """Suppress a NEW_PORT that was not listening on the previous cycle.

    Observed on the target over 5 days: an ephemeral high port appears around
    00:04 and disappears, producing an alert pair one minute apart
    (4 items -> 5 items -> 4 items). That is churn, not an attack.

    A port must be listening on two consecutive scans (>=2 minutes) before it
    counts. A real backdoor listener persists for far longer than that, so this
    does not weaken detection; it removes the nightly flap. Every other residue
    type is passed through untouched.
    """
    kept = []
    for r in residues:
        if r.residue_type.value == "new_port":
            try:
                port = int(str(r.target).strip())
            except (TypeError, ValueError):
                kept.append(r)
                continue
            if port not in prev_ports:
                continue          # first sighting: wait for confirmation
        kept.append(r)
    return kept


def signature(residues, incident) -> str:
    """Stable fingerprint of the current finding set.

    Includes the incident state so that a transition such as
    POSSIBLE -> CORROBORATED, or -> CONTAINED, counts as a change even if the
    residue set itself is identical.
    """
    parts = sorted(
        f"{r.residue_type.value}|{r.target}|{r.sha256_after or ''}"
        for r in actionable(residues)
    )
    state = incident.state.value if incident is not None else "none"
    parts.append(f"incident:{state}")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16]


def classify_change(prev_sig: str | None,
                    new_sig: str,
                    prev_count: int,
                    new_count: int) -> str:
    """Decide what this cycle means for an operator.

    Returns one of:
      "baseline"  first ever cycle, nothing to compare against
      "quiet"     nothing changed
      "new"       findings appeared where there were none
      "changed"   the finding set or incident state changed
      "cleared"   findings that existed are now gone
    """
    if prev_sig is None:
        return "new" if new_count > 0 else "baseline"
    if prev_sig == new_sig:
        return "quiet"
    if new_count == 0 and prev_count > 0:
        return "cleared"
    if prev_count == 0 and new_count > 0:
        return "new"
    return "changed"


def describe_change(kind: str, residue_count: int, incident_state: str) -> str:
    """One-line human summary, built from the status record rather than from
    live objects so the alert text and the saved JSON cannot disagree."""
    if kind == "baseline":
        return "engine started; clean state, no residue"
    if kind == "quiet":
        return f"no change ({residue_count} residue item(s))"
    if kind == "cleared":
        return "all previously detected residue has cleared"
    label = "NEW" if kind == "new" else "CHANGED"
    return (f"{label} residue set: {residue_count} item(s), "
            f"incident state {incident_state.upper()}")


# --------------------------------------------------------------------------
# I/O
# --------------------------------------------------------------------------

def _write_json_atomic(path: str, payload: dict[str, Any]) -> None:
    """Write via a temp file + rename so readers never see a partial file."""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True, default=str)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError as exc:
        print(f"[daemon] warn: cannot write {path}: {exc}", file=sys.stderr)


def load_status() -> dict[str, Any] | None:
    try:
        with open(STATUS_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def run_cycle(name: str = "local",
              prev_ports: set[int] | None = None,
              debounce: bool = True) -> dict[str, Any]:
    """Perform exactly one detection cycle and return the status record."""
    started = time.monotonic()

    doc = baseline_mod.load(name)
    baseline_ok = baseline_mod.verify(doc)

    # Collect once and reuse: the port debounce needs the same snapshot the
    # detector diffed against.
    current = collectors.collect_all()
    residues = detector.scan(doc, current=current)

    ports_now = {int(p["port"])
                 for p in current.get("ports", {}).get("listening_ports", [])}
    if debounce and prev_ports is not None:
        residues = debounce_transient_ports(residues, prev_ports)

    events: list = []
    web_events: list = []
    if os.path.exists(AUDIT_LOG):
        since = time.time() - Spec.LOOKBACK_HOURS * 3600
        events = auditlog_source.read_audit_log(AUDIT_LOG, since=since)
        web_events = nginx_access.parse_access_log(ACCESS_LOG, since=since)

    incident = forensic.correlate(residues, events + web_events)
    elapsed = time.monotonic() - started

    return {
        "scanned_at": time.time(),
        "scanned_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "baseline": name,
        "baseline_manifest_ok": baseline_ok,
        "residue_count": len(actionable(residues)),
        "residue": [
            {
                "type": r.residue_type.value,
                "target": r.target,
                "severity": r.severity,
                "sha256_after": r.sha256_after,
            }
            for r in actionable(residues)
        ],
        "incident_state": incident.state.value if incident else "none",
        "incident_id": incident.incident_id if incident else None,
        "signature": signature(residues, incident),
        "ports_now": sorted(ports_now),
        "cycle_seconds": round(elapsed, 3),
    }


def save_alert(stamp: str, kind: str, message: str,
               status: dict[str, Any]) -> str:
    try:
        os.makedirs(ARTIFACT_DIR, exist_ok=True)
        path = os.path.join(ARTIFACT_DIR, f"alert-{stamp}-{kind}.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("=" * 68 + "\n")
            fh.write(f"  DETECTION ALERT  [{kind.upper()}]\n")
            fh.write("=" * 68 + "\n")
            fh.write(f"  {message}\n\n")
            fh.write(json.dumps(status, indent=2, sort_keys=True, default=str))
            fh.write("\n")
        os.chmod(path, 0o600)
        return path
    except OSError as exc:
        print(f"[daemon] warn: cannot save alert: {exc}", file=sys.stderr)
        return ""


# --------------------------------------------------------------------------
# loop
# --------------------------------------------------------------------------

def _stamp() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def run(interval: int, name: str, once: bool, quiet: bool) -> int:
    stop = {"flag": False}

    def _handle(signum, _frame):
        stop["flag"] = True
        print(f"\n[daemon] signal {signum}: stopping after current step",
              file=sys.stderr)

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)

    prev = load_status()
    prev_sig = prev.get("signature") if prev else None
    prev_count = int(prev.get("residue_count", 0)) if prev else 0
    prev_ports = set(prev.get("ports_now", [])) if prev else None
    cycles = int(prev.get("cycles", 0)) if prev else 0
    alerts = int(prev.get("alerts", 0)) if prev else 0

    print(f"[daemon] attack residue detection engine")
    print(f"[daemon] interval   : {interval}s")
    print(f"[daemon] baseline   : {name}")
    print(f"[daemon] status file: {STATUS_FILE}")
    if prev:
        print(f"[daemon] resuming   : prev signature {prev_sig}, "
              f"{prev_count} residue item(s)")
    print("[daemon] running; Ctrl-C or SIGTERM to stop", flush=True)

    while True:
        cycles += 1
        try:
            status = run_cycle(name, prev_ports=prev_ports)
            error = None
        except Exception as exc:                      # noqa: BLE001
            # A 24/7 loop must survive a single bad cycle.
            cycles_status = {"scanned_at": time.time(),
                             "scanned_at_iso": time.strftime(
                                 "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                             "error": f"{type(exc).__name__}: {exc}"}
            _write_json_atomic(STATUS_FILE, {**cycles_status,
                                             "cycles": cycles,
                                             "alerts": alerts})
            print(f"[daemon] cycle error: {exc}", file=sys.stderr, flush=True)
            if once or stop["flag"]:
                return 1
            _sleep(interval, stop)
            continue

        kind = classify_change(prev_sig, status["signature"],
                               prev_count, status["residue_count"])
        message = describe_change(kind, status["residue_count"],
                                  status["incident_state"])

        alert_path = ""
        if kind not in ("quiet",):
            alerts += 1
            alert_path = save_alert(_stamp(), kind, message, status)

        status.update({
            "cycles": cycles,
            "alerts": alerts,
            "interval": interval,
            "last_change": kind,
            "last_message": message,
            "alert_file": alert_path,
            "pid": os.getpid(),
        })
        _write_json_atomic(STATUS_FILE, status)

        if not quiet or kind not in ("quiet", "baseline"):
            print(f"[daemon] {status['scanned_at_iso']}  {kind:<8} "
                  f"{message}  ({status['cycle_seconds']}s)", flush=True)
        if alert_path:
            print(f"[daemon] alert -> {alert_path}", flush=True)

        prev_sig = status["signature"]
        prev_count = status["residue_count"]
        prev_ports = set(status.get("ports_now", []))

        if once or stop["flag"]:
            break
        _sleep(interval, stop)

    print("[daemon] stopped", flush=True)
    return 0


def _sleep(seconds: int, stop: dict[str, bool]) -> None:
    """Sleep in slices so shutdown is responsive."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if stop["flag"]:
            return
        time.sleep(min(_SLEEP_SLICE, max(0.0, deadline - time.monotonic())))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="residue-daemon",
        description="Continuous attack residue detection engine")
    p.add_argument("--interval", type=int, default=Spec.SCAN_INTERVAL_SECONDS,
                   help=f"seconds between scans (default: "
                        f"{Spec.SCAN_INTERVAL_SECONDS})")
    p.add_argument("--name", default="local", help="baseline name (default: local)")
    p.add_argument("--once", action="store_true",
                   help="run a single cycle and exit (for tests / systemd timer)")
    p.add_argument("--quiet", action="store_true",
                   help="only print when something changes")
    a = p.parse_args(argv)
    if a.interval < 1:
        p.error("--interval must be >= 1")
    return run(a.interval, a.name, a.once, a.quiet)


if __name__ == "__main__":
    raise SystemExit(main())
