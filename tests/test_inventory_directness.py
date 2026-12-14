import unittest

from crab_risk_scan.reports import markdown, summary
from crab_risk_scan.triage import link_inventory
from test_reports import cyclonedx


class InventoryDirectness(unittest.TestCase):
    def test_only_rooted_paths_establish_directness(self):
        components = [{"name": ref, "bom-ref": ref} for ref in ("a", "b", "c", "d", "file")]
        graph = [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": ["a", "app"]},
                 {"ref": "c", "dependsOn": ["d"]}]
        for edges in (None, [], graph, graph + [{"ref": "app", "dependsOn": []}]):
            inventory = link_inventory(cyclonedx(components, edges), [])
            self.assertEqual([c["direct"] for c in inventory["components"]], [None] * 5)
            counts = summary.inventory_summary({"inventory": inventory})
            self.assertEqual(counts["unknown"], 5)
            self.assertIn("Transitive: 0. Unknown: 5.", markdown.inventory_lines({"inventory": counts})[0])

        graph.append({"ref": "app", "dependsOn": ["a"]})
        inventory = link_inventory(cyclonedx(components, graph), [])
        self.assertEqual([c["direct"] for c in inventory["components"]], [True, False, None, None, None])
        counts = summary.inventory_summary({"inventory": inventory})
        self.assertEqual((counts["direct"], counts["transitive"], counts["unknown"]), (1, 1, 3))
