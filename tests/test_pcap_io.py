"""
Unit tests for PCAP file reader and writer.
"""

import unittest
import os
import tempfile
import struct
from pathlib import Path
from chock.pcap import PcapReader, PcapWriter, build_ethernet_frame, build_ipv4_packet

class TestPcapIO(unittest.TestCase):
    def test_reads_standard_little_endian_microsecond_capture(self):
        payloads = (b"first", b"second")
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory, "little-endian.pcap")
            data = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
            for second, payload in enumerate(payloads, 7):
                data += struct.pack("<IIII", second, 250000, len(payload), len(payload))
                data += payload
            capture.write_bytes(data)
            reader = PcapReader(str(capture))
            try:
                self.assertEqual(reader.read_packets(), [(7.25, b"first"), (8.25, b"second")])
            finally:
                reader.close()

    def test_rejects_unsupported_nanosecond_capture_instead_of_misreading_it(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory, "nanoseconds.pcap")
            capture.write_bytes(struct.pack("<IHHiIII", 0xa1b23c4d, 2, 4, 0, 0, 65535, 1))
            with self.assertRaisesRegex(ValueError, "expected a microsecond capture"):
                PcapReader(str(capture))

    def test_rejects_truncated_packet_records(self):
        global_header = struct.pack(">IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        good = struct.pack(">IIII", 1, 0, 3, 3) + b"abc"
        cases = ((b"\x00" * 15, "record header truncated"),
                 (struct.pack(">IIII", 2, 0, 8, 8) + b"short", "packet data truncated"))
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory, "truncated.pcap")
            for suffix, diagnostic in cases:
                with self.subTest(diagnostic=diagnostic):
                    capture.write_bytes(global_header + good + suffix)
                    reader = PcapReader(str(capture))
                    try:
                        with self.assertRaisesRegex(ValueError, diagnostic):
                            reader.read_packets()
                    finally:
                        reader.close()

    def test_pcap_round_trip(self):
        ip = build_ipv4_packet(0x0A000001, 0x0A000002, 6, b"PCAP_TEST_DATA")
        frame = build_ethernet_frame(b"\x00\x11\x22\x33\x44\x55", b"\xaa\xbb\xcc\xdd\xee\xff", 0x0800, ip)
        
        with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tf:
            temp_path = tf.name
            
        try:
            # Write packet
            writer = PcapWriter(temp_path)
            writer.write_packet(frame, timestamp_sec=1600000000.5)
            writer.close()
            
            # Read packet back
            reader = PcapReader(temp_path)
            pkts = reader.read_packets()
            reader.close()
            
            self.assertEqual(len(pkts), 1)
            ts, read_frame = pkts[0]
            self.assertEqual(read_frame, frame)
            self.assertAlmostEqual(ts, 1600000000.5, places=4)
        finally:
            if os.path.exists(temp_path):
                os.remove(temp_path)

if __name__ == "__main__":
    unittest.main()
