"""Run from the project root:  .venv/Scripts/python.exe -m unittest discover -s tests"""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import discover_toniot_activity_windows as mod

HEADER = "ts,src_ip,src_port,dst_ip,dst_port,proto,service,duration,conn_state,label,type"


def flow(ts, src="10.0.0.1", sport=1000, dst="10.0.0.9", dport=80, proto="tcp",
         service="-", duration=0, type_="scanning"):
    label = 0 if type_ == "normal" else 1
    return f"{ts},{src},{sport},{dst},{dport},{proto},{service},{duration},S0,{label},{type_}"


class DiscoverActivitiesTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def discover(self, *files, **kwargs):
        paths = []
        for i, rows in enumerate(files, start=1):
            path = self.dir / f"part_{i}.csv"
            path.write_text("\n".join([HEADER, *rows]) + "\n", encoding="utf-8-sig")
            paths.append(path)
        with contextlib.redirect_stdout(io.StringIO()):
            return mod.discover_activities(paths, workers=1, **kwargs)

    def test_flows_differing_only_in_source_port_are_all_counted(self):
        windows, _ = self.discover([flow(100, sport=1), flow(100, sport=2), flow(100, sport=3)])
        self.assertEqual(windows["event_count"].tolist(), [3])

    def test_exact_duplicate_rows_are_removed_and_recorded_per_file(self):
        windows, audit = self.discover([flow(100), flow(100), flow(101)], [flow(101), flow(102)])
        self.assertEqual(windows["event_count"].sum(), 3)
        removed = [f.get("exact_duplicates_removed") for f in audit.get("files", [])]
        self.assertEqual(removed, [1, 1])

    def test_activity_spanning_a_file_boundary_is_one_window(self):
        windows, _ = self.discover([flow(100), flow(130)], [flow(131), flow(150)])
        self.assertEqual(windows["event_count"].tolist(), [4])
        self.assertEqual(windows["source_file"].tolist(), ["part_1.csv"])
        self.assertEqual(windows["source_files"].tolist(), ["part_1.csv|part_2.csv"])

    def test_gap_equal_to_threshold_continues_and_larger_gap_splits(self):
        windows, _ = self.discover([flow(0), flow(10), flow(21)], gap_seconds=10)
        self.assertEqual(sorted(windows["event_count"]), [1, 2])

    def test_sources_and_event_types_are_windowed_separately_with_unique_ids(self):
        windows, _ = self.discover(
            [flow(1), flow(1, src="10.0.0.2"), flow(2, type_="normal")],
            [flow(500), flow(500, src="10.0.0.2")])
        self.assertEqual(len(windows), 5)
        self.assertTrue(windows["activity_id"].is_unique)

    def test_unusable_rows_are_excluded_and_recorded(self):
        windows, audit = self.discover([flow("bad"), flow(5, src=""), flow(6)])
        self.assertEqual(windows["event_count"].sum(), 1)
        self.assertEqual(audit.get("files", [{}])[0].get("unusable_rows_removed"), 2)

    def test_invalid_duration_is_recorded_but_event_is_kept(self):
        windows, audit = self.discover([flow(5, duration="-"), flow(6, duration=4)])
        self.assertEqual(windows["event_count"].tolist(), [2])
        self.assertEqual(windows["max_duration"].tolist(), [4])
        self.assertEqual(audit.get("files", [{}])[0].get("invalid_durations"), 1)

    def test_dash_is_not_counted_as_an_identified_service(self):
        windows, _ = self.discover([flow(1), flow(2, service="dns"), flow(3, service="http")])
        self.assertEqual(windows["unique_services"].tolist(), [2])
        self.assertEqual(windows["unidentified_service_events"].tolist(), [1])

    def test_window_reports_observed_diversity_and_times(self):
        windows, _ = self.discover([
            flow(10, dst="a", dport=1), flow(12, dst="b", dport=2, proto="udp", duration=30),
            flow(15, dst="b", dport=3)])
        row = windows.iloc[0]
        self.assertEqual(
            [row.start_ts, row.end_ts, row.activity_duration, row.last_flow_end_ts],
            [10, 15, 5, 42])
        self.assertEqual(
            [row.unique_dst_ips, row.unique_dst_ports, row.unique_protocols], [2, 3, 2])

    def test_missing_column_is_a_clear_error(self):
        path = self.dir / "broken.csv"
        path.write_text("ts,src_ip\n1,10.0.0.1\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "broken.csv.*missing.*type"):
            with contextlib.redirect_stdout(io.StringIO()):
                mod.discover_activities([path], workers=1)

    def test_missing_input_file_stops_the_run(self):
        with self.assertRaises(FileNotFoundError):
            with contextlib.redirect_stdout(io.StringIO()):
                mod.discover_activities([self.dir / "absent.csv"], workers=1)


class ReportTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        path = Path(self._tmp.name) / "part_1.csv"
        rows = [flow(0), flow(20), flow(5, type_="normal"), flow(500, src="b", type_="normal")]
        path.write_text("\n".join([HEADER, *rows]) + "\n", encoding="utf-8")
        self.events, _ = mod.load_events([path], workers=1)

    def test_gap_sensitivity_reports_windows_per_class_and_mixed_label_windows(self):
        table = mod.gap_sensitivity(self.events, [10, 60]).set_index("gap_seconds")
        self.assertEqual(table["scanning_windows"].tolist(), [2, 1])
        self.assertEqual(table["normal_windows"].tolist(), [2, 2])
        self.assertEqual(table["label_blind_mixed_windows"].tolist(), [1, 1])

    def test_distributions_cover_each_class_and_source_file(self):
        table = mod.summarize_distributions(mod.build_windows(self.events, 60))
        row = table[(table.group_by == "type") & (table.group == "scanning")
                    & (table.metric == "event_count")].iloc[0]
        self.assertEqual([row.windows, row["max"], row["total"]], [1, 2, 2])
        self.assertIn("source_file", set(table.group_by))


class PreserveExistingTest(unittest.TestCase):
    def test_existing_output_is_copied_to_archive_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.csv"
            target.write_text("old", encoding="utf-8")
            copy = mod.preserve_existing(target)
            target.write_text("new", encoding="utf-8")
            self.assertEqual(copy.read_text(encoding="utf-8"), "old")
            self.assertEqual(copy.parent.name, "archive")

    def test_nothing_to_preserve_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(mod.preserve_existing(Path(tmp) / "absent.csv"))


if __name__ == "__main__":
    unittest.main()
