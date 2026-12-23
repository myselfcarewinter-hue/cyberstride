"""Run from the project root:  .venv/Scripts/python.exe -m unittest discover -s tests"""
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import describe_toniot_activity_sample as mod


def flows(*rows):
    base = dict(ts=100, src_ip="10.0.0.1", dst_ip="10.0.0.9", dst_port="80", proto="tcp",
                service="-", duration=0.0, src_bytes=0, dst_bytes=0, conn_state="S0")
    return pd.DataFrame([{**base, **r} for r in rows])


def text(*rows):
    return mod.describe(mod.observe(flows(*rows)))


class DescribeTest(unittest.TestCase):
    def test_single_flow_reads_as_singular(self):
        t = text({})
        self.assertIn("1 network flow.", t)
        self.assertIn("1 destination address (private)", t)
        self.assertIn("The flow had a recorded duration of zero.", t)
        self.assertIn("The flow lasted 2.0 seconds.", text({"duration": 2.0}))
        self.assertIn("1 destination port (80)", t)
        self.assertNotIn("1 network flows", t)

    def test_addresses_are_given_by_type_and_never_literally(self):
        t = text({"dst_ip": "10.0.0.1"}, {"dst_ip": "224.0.0.252"}, {"dst_ip": "8.8.8.8"},
                 {"dst_ip": "8.8.8.8"})
        self.assertIn("a private address", t)
        self.assertIn(
            "3 destination addresses (1 multicast, 1 private, 1 public), including the source itself", t)
        self.assertIn("the busiest destination received 2 flows", t)
        self.assertNotRegex(t, r"\d+\.\d+\.\d+\.\d+")

    def test_address_types(self):
        kinds = {"192.168.1.255": "broadcast", "255.255.255.255": "broadcast",
                 "127.0.0.1": "loopback", "169.254.3.4": "link-local", "ff02::2": "multicast",
                 "192.168.1.5": "private", "3.122.49.24": "public", "0.0.0.0": "unspecified"}
        self.assertEqual({ip: mod.address_type(ip) for ip in kinds}, kinds)

    def test_time_span_between_first_and_last_flow_start(self):
        self.assertIn("over 25 seconds", text({}, {"ts": 125}))
        self.assertIn("within the same second", text({}, {}))

    def test_many_ports_are_summarised_with_range_and_most_frequent(self):
        rows = [{"dst_port": str(p)} for p in range(1, 21)] + [{"dst_port": "7"}] * 3
        t = text(*rows)
        self.assertIn("20 destination ports between 1 and 20", t)
        self.assertIn("port 7 (4 flows)", t)

    def test_evenly_spread_ports_name_no_most_frequent_port(self):
        self.assertNotIn("most frequent", text(*[{"dst_port": str(p)} for p in range(1, 21)]))

    def test_icmp_type_codes_are_not_reported_as_ports(self):
        obs = mod.observe(flows({"proto": "icmp", "dst_port": "136"}))
        self.assertEqual(obs["unique_tcp_udp_dst_ports"], 0)
        self.assertNotIn("136", mod.describe(obs))

    def test_services_are_counted_and_component_order_is_ignored(self):
        t = text({"service": "imap;ssl"}, {"service": "ssl;imap"}, {})
        self.assertIn("imap+ssl (2 flows)", t)
        self.assertIn("1 flow had no identified service", t)

    def test_connection_states_are_explained(self):
        self.assertIn("connection attempt with no reply seen: 2", text({}, {}))
        with self.assertRaisesRegex(ValueError, "XX"):
            text({"conn_state": "XX"})

    def test_volume_and_longest_flow(self):
        t = text({"src_bytes": 1500, "dst_bytes": 20, "duration": 3.25}, {})
        self.assertIn("1,500 bytes from the source and 20 bytes from the destinations", t)
        self.assertIn("longest single flow lasted 3.2 seconds", t)

    def test_no_state_wording_or_template_text_reveals_the_class(self):
        rows = [{"conn_state": s, "service": "dns", "proto": p, "duration": 5.0}
                for s in mod.CONNECTION_STATES for p in ("tcp", "udp", "icmp")]
        self.assertEqual(mod.revealing_words(text(*rows)), [])
        self.assertEqual(mod.revealing_words("Normal scan was suspicious"),
                         ["normal", "scan", "suspicious"])


class BuildDescriptionsTest(unittest.TestCase):
    def sample(self, events):
        return pd.DataFrame([dict(sample_id="TON-S001", src_ip="10.0.0.1", type="scanning",
                                  start_ts=100, end_ts=110, event_count=events)])

    def test_output_holds_only_blind_columns(self):
        out = mod.build_descriptions(self.sample(1), flows({}).assign(type="scanning"))
        self.assertFalse({"type", "label", "sample_group", "activity_id", "size_band",
                          "sampling_weight", "start_ts", "source_ip"} & set(out.columns))
        self.assertEqual(out.columns[:2].tolist(), ["sample_id", "incident_description"])

    def test_flow_count_that_differs_from_the_sample_stops_the_run(self):
        with self.assertRaisesRegex(RuntimeError, "TON-S001"):
            mod.build_descriptions(self.sample(2), flows({}).assign(type="scanning"))


class LoadPartTest(unittest.TestCase):
    HEADER = "ts,src_ip,dst_ip,dst_port,proto,service,duration,src_bytes,dst_bytes,conn_state,type"

    def load(self, *rows):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "part.csv"
            path.write_text("\n".join([self.HEADER, *rows]) + "\n", encoding="utf-8")
            return mod.load_part((path, [("a", "normal", 0, 10)]))

    def test_unreadable_number_in_another_window_does_not_turn_numbers_into_text(self):
        part = self.load("1,a,b,80,tcp,-,0,12,30,SF,normal", "1,z,b,80,tcp,-,0,0.0.0.0,1,SF,normal")
        self.assertEqual(part["src_bytes"].sum(), 12)

    def test_unreadable_number_inside_a_sampled_window_stops_the_run(self):
        with self.assertRaisesRegex(ValueError, "src_bytes"):
            self.load("1,a,b,80,tcp,-,0,0.0.0.0,30,SF,normal")


if __name__ == "__main__":
    unittest.main()
