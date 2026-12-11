"""AUTH-02: revision-bound grant use, revocation and fenced leases."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import threading
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("authority_use", ROOT / "src" / "authority_use.py")
assert SPEC and SPEC.loader
authority_use = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = authority_use
SPEC.loader.exec_module(authority_use)

AT = datetime(2026, 8, 14, 12, 0, tzinfo=UTC)
POLICY = "sha256:" + "1" * 64
SUBJECT = "authority://principal/subactor-coding-agent"
LEASE_ID = "authority://lease/subactor/code-autonomy-001"
RESOURCE = "github://wellmanifest/example"


class AuthorityUseTests(unittest.TestCase):
    def setUp(self) -> None:
        path = ROOT / "examples" / "valid" / "subactor-standing-grant.json"
        self.grant = json.loads(path.read_text(encoding="utf-8"))
        self.revocations = authority_use.RevocationRegistry()
        self.leases = authority_use.LeaseTable(self.revocations)

    def request(self, grant=None, **overrides):
        grant = self.grant if grant is None else grant
        fields = {
            "grant_id": grant["grantId"],
            "grant_revision": grant["revision"],
            "grant_digest": authority_use.grant_digest(grant),
            "subject": SUBJECT,
            "capability": "subactor://capability/code-repair",
            "resource": RESOURCE,
            "effect": "git.branch.write",
            "policy_digest": POLICY,
            "lease_id": LEASE_ID,
            "lease_epoch": None,
        }
        fields.update(overrides)
        return authority_use.UseRequest(**fields)

    def acquire(self, owner=SUBJECT, at=AT, ttl=timedelta(minutes=10)):
        return self.leases.acquire(LEASE_ID, owner, grant_id=self.grant["grantId"], at=at, ttl=ttl)

    def evaluate(self, request, grant=None, **kwargs):
        options = {
            "at": AT,
            "protected_policy_digest": POLICY,
            "revocations": self.revocations,
            "leases": self.leases,
        }
        options.update(kwargs)
        return authority_use.evaluate_use(
            self.grant if grant is None else grant, request, **options
        )

    def assert_refused(self, decision, code):
        self.assertFalse(decision.allowed, decision)
        self.assertEqual(decision.code, code, decision.as_dict())

    # --- positive path ---------------------------------------------------------------

    def test_current_revision_with_current_lease_is_allowed(self) -> None:
        lease = self.acquire()
        decision = self.evaluate(self.request(lease_epoch=lease.epoch))
        self.assertTrue(decision.allowed, decision.as_dict())
        self.assertEqual(decision.revision, 1)
        self.assertEqual(decision.grant_digest, authority_use.grant_digest(self.grant))
        self.assertEqual(decision.lease_epoch, 1)

    def test_digest_ignores_state_history_and_lease_only(self) -> None:
        base = authority_use.grant_digest(self.grant)
        moved = copy.deepcopy(self.grant)
        moved["state"] = "suspended"
        moved["history"] = []
        moved["lease"]["epoch"] = 9
        self.assertEqual(authority_use.grant_digest(moved), base)
        widened = copy.deepcopy(self.grant)
        widened["scope"]["allowedEffects"].append("git.tag.write")
        self.assertNotEqual(authority_use.grant_digest(widened), base)

    # --- revoked grants ---------------------------------------------------------------

    def test_revocation_registry_refuses_without_document_change(self) -> None:
        lease = self.acquire()
        request = self.request(lease_epoch=lease.epoch)
        self.revocations.revoke(self.grant["grantId"], "operator revoked")
        self.assert_refused(self.evaluate(request), authority_use.REVOKED)

    def test_revoked_state_refuses(self) -> None:
        revoked = copy.deepcopy(self.grant)
        revoked["state"] = "revoked"
        self.assert_refused(self.evaluate(self.request(revoked), revoked), authority_use.REVOKED)

    def test_kill_switch_refuses_use_and_lease_acquisition(self) -> None:
        lease = self.acquire()
        self.revocations.kill("incident")
        self.assert_refused(
            self.evaluate(self.request(lease_epoch=lease.epoch)), authority_use.REVOKED
        )
        with self.assertRaises(authority_use.AuthorityRefused) as raised:
            self.acquire(at=AT + timedelta(minutes=11))
        self.assertEqual(raised.exception.code, authority_use.REVOKED)

    def test_revocation_needs_a_reason(self) -> None:
        with self.assertRaises(ValueError):
            self.revocations.revoke(self.grant["grantId"], " ")

    def test_inactive_states_refuse(self) -> None:
        for state in ("issued", "suspended", "expired", "exhausted", None):
            grant = copy.deepcopy(self.grant)
            grant["state"] = state
            self.assert_refused(self.evaluate(self.request(grant), grant), authority_use.USE_STATE)

    # --- stale grants -----------------------------------------------------------------

    def test_request_bound_to_previous_revision_is_stale(self) -> None:
        lease = self.acquire()
        request = self.request(lease_epoch=lease.epoch)
        renewed = copy.deepcopy(self.grant)
        renewed["revision"] = 2
        self.assert_refused(self.evaluate(request, renewed), authority_use.STALE)

    def test_same_revision_with_changed_content_is_stale(self) -> None:
        lease = self.acquire()
        request = self.request(lease_epoch=lease.epoch)
        narrowed = copy.deepcopy(self.grant)
        narrowed["scope"]["allowedEffects"] = ["pull-request.create"]
        decision = self.evaluate(request, narrowed)
        self.assert_refused(decision, authority_use.STALE)
        self.assertEqual(decision.finding.path, "/grantDigest")

    def test_policy_change_makes_grant_stale(self) -> None:
        lease = self.acquire()
        request = self.request(lease_epoch=lease.epoch)
        self.assert_refused(
            self.evaluate(request, protected_policy_digest="sha256:" + "9" * 64),
            authority_use.STALE,
        )
        self.assert_refused(
            self.evaluate(
                self.request(lease_epoch=lease.epoch, policy_digest="sha256:" + "8" * 64)
            ),
            authority_use.STALE,
        )

    # --- exact scope, time and budgets ------------------------------------------------

    def test_scope_mismatches_refuse(self) -> None:
        lease = self.acquire()
        for overrides in (
            {"subject": "authority://principal/other"},
            {"capability": "subactor://capability/other"},
            {"resource": "github://wellmanifest/other"},
            {"effect": "git.main.write"},
            {"effect": "pull-request.merge"},
            {"grant_id": "authority://grant/other"},
        ):
            with self.subTest(overrides=overrides):
                request = self.request(lease_epoch=lease.epoch, **overrides)
                self.assert_refused(self.evaluate(request), authority_use.USE_SCOPE)

    def test_validity_window_and_budgets(self) -> None:
        lease = self.acquire()
        request = self.request(lease_epoch=lease.epoch)
        self.assert_refused(
            self.evaluate(request, at=datetime(2026, 7, 31, tzinfo=UTC)), authority_use.USE_TIME
        )
        self.assert_refused(self.evaluate(request, uses_consumed=20), authority_use.USE_BUDGET)
        self.assert_refused(self.evaluate(request, in_flight=1), authority_use.USE_BUDGET)
        with self.assertRaises(ValueError):
            self.evaluate(request, at=datetime(2026, 8, 14, 12, 0))

    # --- leases and fencing -----------------------------------------------------------

    def test_lease_policy_is_enforced(self) -> None:
        self.assert_refused(self.evaluate(self.request(lease_epoch=1)), authority_use.USE_LEASE)
        lease = self.acquire()
        self.assert_refused(
            self.evaluate(self.request(lease_epoch=lease.epoch, lease_id="authority://lease/x")),
            authority_use.USE_LEASE,
        )
        self.assert_refused(
            self.evaluate(self.request(lease_epoch=lease.epoch), at=AT + timedelta(minutes=10)),
            authority_use.USE_LEASE,
        )
        self.assert_refused(
            self.evaluate(self.request(lease_epoch=lease.epoch), leases=None),
            authority_use.USE_LEASE,
        )
        lease_free = copy.deepcopy(self.grant)
        lease_free["lease"] = {"required": False}
        self.assert_refused(
            self.evaluate(self.request(lease_free, lease_epoch=1), lease_free),
            authority_use.USE_LEASE,
        )
        allowed = self.evaluate(self.request(lease_free, lease_id=None), lease_free)
        self.assertTrue(allowed.allowed, allowed.as_dict())

    def test_lease_is_exclusive_until_expiry(self) -> None:
        self.acquire()
        with self.assertRaises(authority_use.AuthorityRefused) as raised:
            self.acquire(owner="authority://principal/intruder")
        self.assertEqual(raised.exception.code, authority_use.USE_LEASE)

    def test_stale_epoch_after_takeover_is_fenced(self) -> None:
        first = self.acquire()
        second = self.acquire(at=AT + timedelta(minutes=11))
        self.assertGreater(second.epoch, first.epoch)
        later = AT + timedelta(minutes=12)
        self.assert_refused(
            self.evaluate(self.request(lease_epoch=first.epoch), at=later), authority_use.FENCED
        )
        self.assertTrue(self.evaluate(self.request(lease_epoch=second.epoch), at=later).allowed)

    def test_target_refuses_older_epoch_after_newer_write(self) -> None:
        target = authority_use.FencedTarget()
        state: list[str] = []
        first = self.acquire()
        second = self.acquire(at=AT + timedelta(minutes=11))
        target.apply(RESOURCE, second.epoch, lambda: state.append("second"))
        with self.assertRaises(authority_use.AuthorityRefused) as raised:
            target.apply(RESOURCE, first.epoch, lambda: state.append("first-late"))
        self.assertEqual(raised.exception.code, authority_use.FENCED)
        self.assertEqual(state, ["second"])
        for bad in (0, -1, True, None):
            with self.assertRaises(authority_use.AuthorityRefused):
                target.apply(RESOURCE, bad, lambda: None)

    def test_concurrent_mutations_are_fenced(self) -> None:
        target = authority_use.FencedTarget()
        applied: list[int] = []
        refused: list[int] = []
        lock = threading.Lock()
        epochs = [self.acquire(at=AT + timedelta(minutes=11 * i)).epoch for i in range(40)]
        self.assertEqual(epochs, list(range(1, 41)))
        barrier = threading.Barrier(len(epochs))

        def write(epoch: int) -> None:
            barrier.wait()
            try:
                target.apply(RESOURCE, epoch, lambda: applied.append(epoch))
            except authority_use.AuthorityRefused:
                with lock:
                    refused.append(epoch)

        threads = [threading.Thread(target=write, args=(e,)) for e in reversed(epochs)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(applied, sorted(applied), "an older epoch was applied after a newer one")
        self.assertEqual(sorted(applied + refused), epochs)
        self.assertEqual(target.highest(RESOURCE), 40)
        self.assertIn(40, applied)

    def test_fenced_mutation_evaluates_before_applying(self) -> None:
        target = authority_use.FencedTarget()
        lease = self.acquire()
        request = self.request(lease_epoch=lease.epoch)
        options = {
            "at": AT,
            "protected_policy_digest": POLICY,
            "revocations": self.revocations,
            "leases": self.leases,
        }
        self.assertEqual(
            authority_use.fenced_mutation(self.grant, request, target, lambda: "done", **options),
            "done",
        )
        self.revocations.revoke(self.grant["grantId"], "revoked mid-run")
        calls: list[str] = []
        with self.assertRaises(authority_use.AuthorityRefused) as raised:
            authority_use.fenced_mutation(
                self.grant, request, target, lambda: calls.append("x"), **options
            )
        self.assertEqual(raised.exception.code, authority_use.REVOKED)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
