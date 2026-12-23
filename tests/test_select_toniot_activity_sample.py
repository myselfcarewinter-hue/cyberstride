"""Run from the project root:  .venv/Scripts/python.exe -m unittest discover -s tests"""
import sys
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import select_toniot_activity_sample as mod

SCANNER_PAIRS = [("scanner", f"host{i}") for i in range(12)]


def pairs(*extra):
    return pd.DataFrame([*SCANNER_PAIRS, *extra], columns=["src_ip", "dst_ip"])


def windows(rows):
    df = pd.DataFrame(rows, columns=["src_ip", "type", "event_count", "start_ts", "end_ts"])
    df.insert(0, "activity_id", [f"w{i:04d}" for i in range(len(df))])
    return df


def population():
    rows = [("scanner", "scanning", 5000, 100, 200), ("scanner", "scanning", 4, 210, 220)]
    for size in (1, 5, 50, 500, 5000):
        rows += [("host1", "scanning", size, 100, 150)] * 8
        rows += [("host2", "normal", size, 0, 10)] * 20
    return windows(rows)


class AssignGroupsTest(unittest.TestCase):
    def test_groups_follow_who_contacts_many_destinations(self):
        w = windows([("scanner", "scanning", 9, 0, 1), ("host1", "scanning", 9, 0, 1),
                     ("scanner", "normal", 9, 0, 1)])
        groups = mod.assign_groups(w, pairs(("host1", "scanner")))
        self.assertEqual(groups.tolist(), ["scanner", "reply", "normal"])

    def test_scanning_flow_not_sent_to_a_scanner_stops_the_run(self):
        w = windows([("host1", "scanning", 9, 0, 1)])
        with self.assertRaisesRegex(ValueError, "host1"):
            mod.assign_groups(w, pairs(("host1", "elsewhere")))


class SizeBandTest(unittest.TestCase):
    def test_band_edges(self):
        bands = mod.size_bands(pd.Series([1, 2, 9, 10, 99, 100, 999, 1000]))
        self.assertEqual(bands.tolist(), ["1", "2-9", "2-9", "10-99", "10-99",
                                          "100-999", "100-999", "1000+"])


class SelectSampleTest(unittest.TestCase):
    def select(self, w=None, seed=42):
        w = population() if w is None else w
        return mod.select_sample(w, pairs(("host1", "scanner")), per_band=5, seed=seed)

    def test_every_scanner_window_is_kept_with_weight_one(self):
        scanner = self.select().query("sample_group == 'scanner'")
        self.assertEqual(len(scanner), 2)
        self.assertEqual(scanner["sampling_weight"].tolist(), [1, 1])

    def test_each_band_of_the_other_groups_gets_the_same_number(self):
        sample = self.select()
        counts = sample[sample.sample_group != "scanner"].groupby(
            ["sample_group", "size_band"]).size()
        self.assertEqual(len(counts), 10)
        self.assertEqual(set(counts), {5})

    def test_weights_recover_the_population_size(self):
        self.assertAlmostEqual(self.select()["sampling_weight"].sum(), len(population()))

    def test_band_smaller_than_the_quota_is_taken_whole(self):
        w = windows([("host2", "normal", 1, 0, 1)] * 3)
        sample = self.select(w)
        self.assertEqual(len(sample), 3)
        self.assertEqual(set(sample["sampling_weight"]), {1})

    def test_same_seed_repeats_even_if_input_order_changes(self):
        w = population()
        first = self.select(w)
        second = self.select(w.sample(frac=1, random_state=1))
        self.assertEqual(first["activity_id"].tolist(), second["activity_id"].tolist())
        self.assertNotEqual(set(first["activity_id"]), set(self.select(seed=7)["activity_id"]))

    def test_sample_ids_are_unique_and_not_ordered_by_group(self):
        sample = self.select()
        self.assertTrue(sample["sample_id"].is_unique)
        changes = (sample["sample_group"] != sample["sample_group"].shift()).sum()
        self.assertGreater(changes, 3)

    def test_overlap_with_scanning_period_is_recorded(self):
        sample = self.select().set_index("sample_group")
        self.assertFalse(sample.loc["normal", "in_scanning_period"].any())
        self.assertTrue(sample.loc["reply", "in_scanning_period"].all())


if __name__ == "__main__":
    unittest.main()
