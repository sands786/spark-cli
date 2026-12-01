from __future__ import annotations

import unittest

from spark_cli.sandbox.capabilities import (
    ActionClassification,
    CapabilityManifest,
    TOXIC_CAPABILITY_PAIRS,
    toxic_flow_denied,
    toxic_flow_findings,
)


class CapabilityManifestTests(unittest.TestCase):
    def test_default_manifest(self) -> None:
        manifest = CapabilityManifest(backend="docker")
        self.assertEqual(manifest.backend, "docker")
        self.assertEqual(manifest.filesystem, "none")
        self.assertEqual(manifest.network, "off")
        self.assertEqual(manifest.secrets, "none")
        self.assertEqual(manifest.persistence, "ephemeral")
        self.assertEqual(manifest.privilege, "non-root")
        self.assertEqual(manifest.inbound, "none")
        self.assertEqual(manifest.cost, "free-local")

    def test_to_dict(self) -> None:
        manifest = CapabilityManifest(backend="docker")
        as_dict = manifest.to_dict()
        self.assertEqual(as_dict["backend"], "docker")
        self.assertEqual(as_dict["filesystem"], "none")

    def test_risk_badges_defaults_minimal(self) -> None:
        manifest = CapabilityManifest(backend="docker")
        badges = manifest.risk_badges()
        self.assertEqual(badges, ["backend:docker", "fs:none", "network:off"])

    def test_risk_badges_secrets(self) -> None:
        manifest = CapabilityManifest(backend="docker", secrets="named-env")
        badges = manifest.risk_badges()
        self.assertIn("secrets:named-env", badges)

    def test_risk_badges_persistence(self) -> None:
        manifest = CapabilityManifest(backend="ssh", persistence="named-target")
        badges = manifest.risk_badges()
        self.assertIn("persistence:named-target", badges)

    def test_risk_badges_privilege(self) -> None:
        manifest = CapabilityManifest(backend="docker", privilege="root")
        badges = manifest.risk_badges()
        self.assertIn("privilege:root", badges)

    def test_risk_badges_inbound(self) -> None:
        manifest = CapabilityManifest(backend="docker", inbound="authenticated")
        badges = manifest.risk_badges()
        self.assertIn("inbound:authenticated", badges)

    def test_risk_badges_cost(self) -> None:
        manifest = CapabilityManifest(backend="modal", cost="bounded-cloud")
        badges = manifest.risk_badges()
        self.assertIn("cost:bounded-cloud", badges)

    def test_risk_badges_all_non_default(self) -> None:
        manifest = CapabilityManifest(
            backend="ssh",
            filesystem="host",
            network="on",
            secrets="host-env",
            persistence="named-target",
            privilege="root",
            inbound="public",
            cost="metered-cloud",
        )
        badges = manifest.risk_badges()
        self.assertIn("secrets:host-env", badges)
        self.assertIn("persistence:named-target", badges)
        self.assertIn("privilege:root", badges)
        self.assertIn("inbound:public", badges)
        self.assertIn("cost:metered-cloud", badges)


class ToxicFlowTests(unittest.TestCase):
    def test_no_toxic_pair(self) -> None:
        findings = toxic_flow_findings({"read_only", "metadata"})
        self.assertEqual(findings, [])

    def test_secret_plus_network_write_is_toxic(self) -> None:
        findings = toxic_flow_findings({"secret_access", "network_write"})
        self.assertEqual(len(findings), 1)
        self.assertIn("exfiltrate", findings[0].lower())

    def test_secret_plus_artifact_publish_is_toxic(self) -> None:
        findings = toxic_flow_findings({"secret_access", "artifact_publish"})
        self.assertEqual(len(findings), 1)
        self.assertIn("leak", findings[0].lower())

    def test_memory_write_plus_policy_change_is_toxic(self) -> None:
        findings = toxic_flow_findings({"memory_write", "policy_change"})
        self.assertEqual(len(findings), 1)

    def test_untrusted_artifact_plus_execute_is_toxic(self) -> None:
        findings = toxic_flow_findings({"untrusted_artifact", "execute"})
        self.assertEqual(len(findings), 1)

    def test_deploy_plus_stale_doctor_is_toxic(self) -> None:
        findings = toxic_flow_findings({"deploy", "stale_doctor"})
        self.assertEqual(len(findings), 1)

    def test_multiple_toxic_pairs(self) -> None:
        findings = toxic_flow_findings({"secret_access", "network_write", "artifact_publish"})
        self.assertEqual(len(findings), 2)

    def test_toxic_flow_denied_true(self) -> None:
        self.assertTrue(toxic_flow_denied({"secret_access", "network_write"}))

    def test_toxic_flow_denied_false(self) -> None:
        self.assertFalse(toxic_flow_denied({"read_only"}))

    def test_accepts_various_collection_types(self) -> None:
        ops = frozenset({"secret_access", "network_write"})
        self.assertTrue(toxic_flow_denied(ops))
        self.assertTrue(toxic_flow_denied(list(ops)))
        self.assertTrue(toxic_flow_denied(tuple(ops)))


class ActionClassificationTests(unittest.TestCase):
    def test_to_dict(self) -> None:
        manifest = CapabilityManifest(backend="docker")
        action = ActionClassification(
            action_id="test",
            mode="read_only",
            capabilities=manifest,
            operations=frozenset({"read_only"}),
        )
        as_dict = action.to_dict()
        self.assertEqual(as_dict["action_id"], "test")
        self.assertEqual(as_dict["mode"], "read_only")
        self.assertIn("capabilities", as_dict)
        self.assertEqual(as_dict["toxic_findings"], [])

    def test_toxic_findings_delegates(self) -> None:
        manifest = CapabilityManifest(backend="docker")
        action = ActionClassification(
            action_id="test",
            mode="mutating",
            capabilities=manifest,
            operations=frozenset({"secret_access", "network_write"}),
        )
        findings = action.toxic_findings()
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
