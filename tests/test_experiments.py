"""Preflight checks that need no VM, engines or numerical packages."""
from collections import Counter, defaultdict
import unittest

from matrix import matrix, tuic_recheck, LANES, LINKS, PRIMARY, STEADY, WARM


class Schedule(unittest.TestCase):
    def test_reproducible_disjoint_and_balanced(self):
        jobs = matrix()
        self.assertEqual(jobs, matrix())
        self.assertEqual(len(jobs), len({j["id"] for j in jobs}))
        self.assertEqual(len(jobs), 1540)
        self.assertGreaterEqual(WARM, 5)
        self.assertGreaterEqual(STEADY, 30)
        loads = Counter(j["lane"] for j in jobs)
        self.assertEqual(len(loads), LANES)
        self.assertEqual(len(set(loads.values())), 1)

    def test_paired_main_and_order(self):
        blocks = defaultdict(dict)
        for j in matrix():
            if j["stage"] in ("main", "order", "wait"):
                blocks[j["scene"], j["mode"], j["trial"]][j["group"]] = j["lane"]
        for scene in PRIMARY:
            for trial in range(1, 11):
                for mode in ("d", "u", "bi", "ud0", "du0", "ud1", "du1", "ud5", "du5", "udr", "dur"):
                    entries = blocks[scene, mode, trial]
                    self.assertEqual(set(entries), set("ABCD" if mode in ("d", "u") else "AC"))
                    self.assertEqual(set(entries.values()), {blocks[scene, "u", trial]["A"]})

    def test_scans_and_udp(self):
        links = set(LINKS.values())
        self.assertTrue({(v, 150, 0) for v in (100, 200, 300, 400, 500, 750, 1000)} <= links)
        self.assertTrue({(500, v, 0) for v in (20, 50, 100, 150, 200, 250)} <= links)
        udp = Counter((j["proto"], j["group"], j["size"], j["offered"]) for j in matrix() if j["stage"] == "udp")
        for proto in ("native", "hy2", "tuic", "ss", "wg"):
            for group in "AB":
                for size in (128, 512, 1000, 1200):
                    self.assertEqual(udp[proto, group, size, 10], 3)
                for rate in (1.6, 10, 50, 100, 160, 190):
                    self.assertEqual(udp[proto, group, 1000, rate], 3)

    def test_supplement_does_not_replace_failed_deliveries(self):
        jobs = tuic_recheck()
        self.assertEqual(jobs, tuic_recheck())
        self.assertEqual(len({j["id"] for j in matrix()+jobs}), 1570)
        self.assertEqual(Counter((j["stage"], j["size"]) for j in jobs),
                         {("tuic-rewrite", 1000): 10, ("tuic-rewrite", 1200): 10, ("tuic-alias", 1200): 10})
        self.assertTrue(all(j["proto"] == "tuic" and j["group"] == "A" and j["offered"] == 10 for j in jobs))
