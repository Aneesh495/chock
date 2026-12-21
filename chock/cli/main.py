"""
Chock CLI: Unified Command Line Tool for P4 Data Plane Verification.
"""

import sys
import os
import time
import argparse
from typing import List

from ..parser.parser import parse_p4_source
from ..pipeline import ChockSwitchPipeline
from ..pcap import build_ipv4_packet, build_ethernet_frame, build_netcache_packet, build_market_feed_packet

def cmd_check(args):
    """Parses and validates all P4 files in the repository."""
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    p4_dir = os.path.abspath(getattr(args, "sources", None) or os.path.join(repo_root, "p4"))
    
    print(f"Scanning P4 source files in {p4_dir}...")
    p4_files = []
    def scan_error(error):
        raise error

    try:
        for root, dirs, files in os.walk(p4_dir, onerror=scan_error):
            for f in sorted(files):
                if f.endswith(".p4"):
                    p4_files.append(os.path.join(root, f))
    except OSError as error:
        print(f"Unable to scan P4 sources: {error}", file=sys.stderr)
        raise SystemExit(1) from None

    if not p4_files:
        print(f"No P4 source files found in {p4_dir}; pass --sources DIR.", file=sys.stderr)
        raise SystemExit(2)

    total_headers = 0
    total_structs = 0
    total_tables = 0
    total_actions = 0
    total_lines = 0
    start_time = time.time()
    
    for f in p4_files:
        rel = os.path.relpath(f, repo_root)
        try:
            with open(f, "r", encoding="utf-8") as fh:
                source = fh.read()
            prog = parse_p4_source(source, f)
        except (OSError, UnicodeError, SyntaxError) as error:
            print(f"Unable to parse {rel}: {error}", file=sys.stderr)
            raise SystemExit(1) from None
        lines = source.count("\n") + int(bool(source) and not source.endswith("\n"))
        total_lines += lines
            
        total_headers += len(prog.headers)
        total_structs += len(prog.structs)
        for c in prog.controls:
            total_tables += len(c.tables)
            total_actions += len(c.actions)
            
        print(f"  [OK] {rel:<40} ({lines} lines)")
        
    elapsed = time.time() - start_time
    print("\nVerification Summary:")
    print(f"  Files Checked:     {len(p4_files)}")
    print(f"  Total Lines:       {total_lines}")
    print(f"  Header Types:      {total_headers}")
    print(f"  Struct Types:      {total_structs}")
    print(f"  Match Tables:      {total_tables}")
    print(f"  Actions:           {total_actions}")
    print(f"  Verification Time: {elapsed:.3f} seconds")
    print("Status: Source scan completed. Full P4 compilation was not run.")

def cmd_sim(args):
    """Simulates packet execution through the data plane pipeline."""
    sw = ChockSwitchPipeline()
    # Program test routing rules
    sw.ipv4_lpm_table.add_entry({"dst_ip": 0x0A000001}, "set_next_hop_unicast", {"port": 4})
    sw.mac_table.add_entry({"dst_mac": "001122334455"}, "set_l2_unicast_egress", {"port": 2})
    
    print("=== Chock Switch Pipeline Simulation ===")
    if args.packet_type == "netcache":
        pkt = build_netcache_packet(op=1, key=0x12345678, val=0)
    elif args.packet_type == "market":
        pkt = build_market_feed_packet(channel_id=1, sequence_number=42, price=15250)
    else:
        ip = build_ipv4_packet(0xC0A80001, 0x0A000001, 6, b"HELLO_CHOCK_DATAPLANE")
        pkt = build_ethernet_frame(b"\\x00\\x11\\x22\\x33\\x44\\x55", b"\\x00\\xaa\\xbb\\xcc\\xdd\\xee", 0x0800, ip)
        
    res = sw.process_packet(pkt, ingress_port=args.port)
    print("\nPipeline Execution Trace:")
    for step in res["trace"]:
        print(f"  --> {step}")
        
    print("\nSimulation Result:")
    print(f"  Egress Port:   {res['metadata']['egress_port']}")
    print(f"  Dropped:       {res['metadata']['drop']}")
    print(f"  Queue Latency: {res['metadata']['latency_ns']} ns")
    print(f"  Queue Depth:   {res['metadata']['queue_depth']} packets")

def cmd_bench(args):
    """Executes high-throughput packet forwarding benchmarks."""
    sw = ChockSwitchPipeline()
    sw.ipv4_lpm_table.add_entry({"dst_ip": 0x0A000001}, "set_next_hop_unicast", {"port": 3})
    
    ip = build_ipv4_packet(0xC0A80001, 0x0A000001, 6, b"BENCHMARK_PAYLOAD_TEST")
    pkt = build_ethernet_frame(b"\\x00\\x11\\x22\\x33\\x44\\x55", b"\\x00\\xaa\\xbb\\xcc\\xdd\\xee", 0x0800, ip)
    
    count = args.count
    print(f"Executing throughput benchmark ({count} packets)...")
    
    start = time.perf_counter()
    for _ in range(count):
        sw.process_packet(pkt, ingress_port=1)
    duration = time.perf_counter() - start
    
    if duration <= 0:
        print("Benchmark interval was too short to measure; increase --count.", file=sys.stderr)
        raise SystemExit(1)

    rate = count / duration
    avg_ns = (duration / count) * 1e9
    print("\nBenchmark Results:")
    print(f"  Packets Forwarded: {count}")
    print(f"  Total Duration:    {duration:.4f} seconds")
    print(f"  Throughput:        {rate:,.0f} packets/sec ({rate/1e6:.2f} Mpps)")
    print(f"  Average Latency:   {avg_ns:.1f} ns per packet")

def cmd_test(args):
    """Executes the full unit and integration test suite."""
    import unittest
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    tests_dir = os.path.abspath(args.tests_dir or os.path.join(repo_root, "tests"))
    if not os.path.isfile(os.path.join(tests_dir, "__init__.py")):
        print(f"No Chock test package in {tests_dir}; pass --tests-dir DIR from a Chock checkout.", file=sys.stderr)
        raise SystemExit(2)
    print(f"Discovering and running tests in {tests_dir}...\n")
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=tests_dir, top_level_dir=os.path.dirname(tests_dir))
    if suite.countTestCases() == 0:
        print(f"No tests discovered in {tests_dir}.", file=sys.stderr)
        raise SystemExit(2)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if not result.wasSuccessful():
        sys.exit(1)

def positive_count(value: str) -> int:
    try:
        count = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("count must be a positive integer") from None
    if count <= 0:
        raise argparse.ArgumentTypeError("count must be a positive integer")
    return count



def ingress_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        port = -1
    if port < 0:
        raise argparse.ArgumentTypeError("ingress port must be a non-negative integer")
    return port


def main():
    parser = argparse.ArgumentParser(description="Chock: Programmable Data Plane Toolchain in P4_16")
    subparsers = parser.add_subparsers(dest="subcommand", help="Subcommand to execute")
    
    p_check = subparsers.add_parser("check", help="Scan P4 sources and index declarations")
    p_check.add_argument("--sources", metavar="DIR", help="Directory containing P4 source files")
    p_test = subparsers.add_parser("test", help="Run full test suite")
    p_test.add_argument("--tests-dir", metavar="DIR", help="Test package directory from a Chock checkout")
    
    p_sim = subparsers.add_parser("sim", help="Simulate a packet through the data plane")
    p_sim.add_argument("--port", type=ingress_port, default=1, help="Ingress port ID")
    p_sim.add_argument("--packet-type", choices=["ipv4", "netcache", "market"], default="ipv4")
    
    p_bench = subparsers.add_parser("bench", help="Run throughput benchmark")
    p_bench.add_argument("--count", type=positive_count, default=50000, help="Number of packets to simulate")
    
    args = parser.parse_args()
    if args.subcommand == "check":
        cmd_check(args)
    elif args.subcommand == "test":
        cmd_test(args)
    elif args.subcommand == "sim":
        cmd_sim(args)
    elif args.subcommand == "bench":
        cmd_bench(args)
    else:
        cmd_check(args)

if __name__ == "__main__":
    main()
