#!/usr/bin/env python3
"""Tests for the continuous detection engine's decision logic.

The point of these tests is the part that is easy to get wrong and expensive to
get wrong: when should the engine alert, and when should it stay quiet? A
detector that alerts every 60 seconds on the same finding trains the operator
to ignore it.

Run: python3 tests/test_daemon.py
"""

from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from residue_system.core.statemodel import (  # noqa: E402
    Incident, IncidentState, Residue, ResidueType,
)
from residue_system.daemon import (  # noqa: E402
    actionable, classify_change, debounce_transient_ports, describe_change,
    signature,
)


def residue(rtype=ResidueType.NEW_SERVICE, target="/etc/systemd/system/x.service",
            sha="", authorized=False):
    return Residue(
        residue_id=f"{rtype.value}:{target}",
        residue_type=rtype,
        target=target,
        sha256_after=sha,
        authorized=authorized,
    )


def incident(state=IncidentState.CORROBORATED):
    return Incident(incident_id="INC-TEST", state=state)


class TestClassifyChange(unittest.TestCase):

    def test_first_cycle_clean_is_baseline(self):
        self.assertEqual(classify_change(None, "abc", 0, 0), "baseline")

    def test_first_cycle_with_findings_is_new(self):
        self.assertEqual(classify_change(None, "abc", 0, 3), "new")

    def test_same_signature_is_quiet(self):
        # The core requirement: a persistent finding must NOT re-alert.
        self.assertEqual(classify_change("abc", "abc", 3, 3), "quiet")

    def test_zero_to_findings_is_new(self):
        self.assertEqual(classify_change("abc", "def", 0, 2), "new")

    def test_findings_to_zero_is_cleared(self):
        self.assertEqual(classify_change("abc", "def", 3, 0), "cleared")

    def test_findings_change_is_changed(self):
        self.assertEqual(classify_change("abc", "def", 3, 2), "changed")

    def test_quiet_even_when_signature_unchanged_and_count_same(self):
        self.assertEqual(classify_change("s", "s", 0, 0), "quiet")


class TestSignature(unittest.TestCase):

    def test_order_independent(self):
        a = [residue(target="/a"), residue(ResidueType.NEW_EXECUTABLE, "/b")]
        b = list(reversed(a))
        self.assertEqual(signature(a, None), signature(b, None))

    def test_changes_when_target_changes(self):
        self.assertNotEqual(
            signature([residue(target="/a")], None),
            signature([residue(target="/b")], None))

    def test_changes_when_content_hash_changes(self):
        """Same path, different content => a new finding, must re-alert."""
        self.assertNotEqual(
            signature([residue(sha="aaa")], None),
            signature([residue(sha="bbb")], None))

    def test_changes_when_incident_state_changes(self):
        r = [residue()]
        self.assertNotEqual(
            signature(r, incident(IncidentState.POSSIBLE)),
            signature(r, incident(IncidentState.CONTAINED)))

    def test_authorized_residue_does_not_affect_signature(self):
        """Maintenance-window changes are not findings."""
        self.assertEqual(
            signature([residue(authorized=True)], None),
            signature([], None))

    def test_signature_is_short_and_stable(self):
        sig = signature([residue()], None)
        self.assertEqual(len(sig), 16)
        self.assertEqual(sig, signature([residue()], None))


class TestActionable(unittest.TestCase):

    def test_filters_authorized(self):
        items = [residue(authorized=True), residue(target="/b")]
        self.assertEqual(len(actionable(items)), 1)
        self.assertEqual(actionable(items)[0].target, "/b")


class TestDescribe(unittest.TestCase):

    def test_quiet_mentions_count(self):
        self.assertIn("no change", describe_change("quiet", 2, "corroborated"))

    def test_cleared_is_explicit(self):
        self.assertIn("cleared", describe_change("cleared", 0, "none"))

    def test_new_mentions_state(self):
        msg = describe_change("new", 3, "corroborated")
        self.assertIn("NEW", msg)
        self.assertIn("CORROBORATED", msg)


class TestTransientPortDebounce(unittest.TestCase):

    def test_first_sighting_of_port_is_suppressed(self):
        """A port seen only this cycle is churn until it is confirmed."""
        items = [residue(ResidueType.NEW_PORT, "40627")]
        self.assertEqual(debounce_transient_ports(items, prev_ports=set()), [])

    def test_confirmed_port_is_kept(self):
        """Listening on two consecutive scans => real, must be reported."""
        items = [residue(ResidueType.NEW_PORT, "8001")]
        kept = debounce_transient_ports(items, prev_ports={8001})
        self.assertEqual(len(kept), 1)

    def test_vanished_port_is_suppressed(self):
        items = [residue(ResidueType.NEW_PORT, "40627")]
        self.assertEqual(
            debounce_transient_ports(items, prev_ports={8001}), [])

    def test_other_residue_types_are_untouched(self):
        """Debounce must not weaken service/file/executable detection, which
        is the actual attack surface."""
        items = [
            residue(ResidueType.NEW_SERVICE, "/etc/systemd/system/x.service"),
            residue(ResidueType.NEW_EXECUTABLE, "/opt/.cache/update"),
            residue(ResidueType.FILE_MODIFIED, "/var/www/college/index.php"),
        ]
        self.assertEqual(len(debounce_transient_ports(items, prev_ports=set())), 3)

    def test_non_numeric_port_target_is_kept(self):
        items = [residue(ResidueType.NEW_PORT, "unknown")]
        self.assertEqual(len(debounce_transient_ports(items, prev_ports=set())), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
