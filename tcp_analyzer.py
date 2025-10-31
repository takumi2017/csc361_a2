import sys
import struct
from collections import namedtuple
from statistics import mean


# Helpers for printing
def fmt_float(x):
    try:
        return f"{x:.6f}"
    except Exception:
        return str(x)

def safe_mean(vals):
    return mean(vals) if vals else None

def min_mean_max(vals):
    if not vals:
        return (None, None, None)
    return (min(vals), mean(vals), max(vals))

def n_or_na(x):
    return str(x) if x is not None else "N/A"


# PCAP constants & structures
ETH_TYPE_IPV4   = 0x0800
ETH_TYPE_8021Q  = 0x8100   # VLAN tag
ETH_TYPE_8021AD = 0x88A8   # Q-in-Q (provider bridging)
DLT_EN10MB      = 1        # Ethernet link-layer in classic pcap

# TCP flag bitmasks (on the low 9 bits of the 16-bit offset/res/flags field)
TCP_FLAG_FIN = 0x001
TCP_FLAG_SYN = 0x002
TCP_FLAG_RST = 0x004
TCP_FLAG_PSH = 0x008
TCP_FLAG_ACK = 0x010
TCP_FLAG_URG = 0x020
TCP_FLAG_ECE = 0x040
TCP_FLAG_CWR = 0x080

ConnKey = namedtuple("ConnKey", ["src_ip", "src_port", "dst_ip", "dst_port"])  # direction of first packet

class Connection:
    __slots__ = (
        "key", "start_time", "end_time",
        "syn_count", "fin_count", "rst_seen",
        "first_packet_is_syn", "packets_a2b", "packets_b2a",
        "bytes_a2b", "bytes_b2a", "total_packets",
        "had_fin", "data_after_fin", "pre_established",
        "window_sizes", "rtt_samples",
        # For RTT matching: two maps, one per direction (A->B and B->A)
        "pending_ack_targets_a2b", "pending_ack_targets_b2a",
        # first endpoints (A is initiator as per first observed packet)
        "a_ip", "a_port", "b_ip", "b_port",
    )
    def __init__(self, key: ConnKey, first_time: float, first_is_syn: bool):
        self.key = key
        self.start_time = first_time
        self.end_time = first_time
        self.syn_count = 0
        self.fin_count = 0
        self.rst_seen = False
        self.first_packet_is_syn = first_is_syn
        self.packets_a2b = 0
        self.packets_b2a = 0
        self.bytes_a2b = 0
        self.bytes_b2a = 0
        self.total_packets = 0
        self.had_fin = False
        self.data_after_fin = False
        self.pre_established = (not first_is_syn)  # for later counting among complete conns
        self.window_sizes = []  # raw window values from both sides
        self.rtt_samples = []
        self.pending_ack_targets_a2b = {}  # ack_target -> send_time
        self.pending_ack_targets_b2a = {}
        self.a_ip, self.a_port, self.b_ip, self.b_port = key.src_ip, key.src_port, key.dst_ip, key.dst_port

    def direction_is_a2b(self, src_ip, src_port, dst_ip, dst_port):
        return (src_ip == self.a_ip and src_port == self.a_port and dst_ip == self.b_ip and dst_port == self.b_port)

    def add_packet(self, ts, src_ip, src_port, dst_ip, dst_port, flags, data_len, window, seq, ack):
        # Update basic timing / counters
        self.end_time = ts
        self.total_packets += 1
        self.window_sizes.append(window)

        # State counters
        if flags & TCP_FLAG_SYN:
            # SYN+ACK is also counted as SYN (spec)
            self.syn_count += 1
        if flags & TCP_FLAG_FIN:
            self.fin_count += 1
            self.had_fin = True
        if flags & TCP_FLAG_RST:
            self.rst_seen = True

        # Directional counts & bytes
        if self.direction_is_a2b(src_ip, src_port, dst_ip, dst_port):
            self.packets_a2b += 1
            self.bytes_a2b += max(0, data_len)
            # RTT bookkeeping: data sent now, expect peer ACK with ack_num == seq + data_len
            if data_len > 0:
                self.pending_ack_targets_a2b[(seq + data_len) & 0xFFFFFFFF] = ts
            # If we've seen FIN before and now there is data, mark open-at-end
            if self.had_fin and data_len > 0:
                self.data_after_fin = True
            # If this is an ACK from A->B, it may acknowledge B->A data
            if flags & TCP_FLAG_ACK:
                t = self.pending_ack_targets_b2a.pop(ack & 0xFFFFFFFF, None)
                if t is not None:
                    rtt = ts - t
                    if rtt >= 0:
                        self.rtt_samples.append(rtt)
        else:
            # packet from B->A
            self.packets_b2a += 1
            self.bytes_b2a += max(0, data_len)
            if data_len > 0:
                self.pending_ack_targets_b2a[(seq + data_len) & 0xFFFFFFFF] = ts
            if self.had_fin and data_len > 0:
                self.data_after_fin = True
            if flags & TCP_FLAG_ACK:
                t = self.pending_ack_targets_a2b.pop(ack & 0xFFFFFFFF, None)
                if t is not None:
                    rtt = ts - t
                    if rtt >= 0:
                        self.rtt_samples.append(rtt)

    # Derived properties / summaries
    def is_complete(self):
        return self.syn_count >= 1 and self.fin_count >= 1

    def status_string(self):
        base = f"S{self.syn_count}F{self.fin_count}"
        if self.rst_seen:
            return base + ", R"
        return base

    def duration(self):
        return max(0.0, (self.end_time - self.start_time))

    def total_bytes(self):
        return self.bytes_a2b + self.bytes_b2a

    def total_pkts(self):
        # The spec wants "both directions" total for complete-conn stats; for per-conn details we also print totals.
        return self.packets_a2b + self.packets_b2a


# Parsing utilities
def read_exact(f, n):
    b = f.read(n)
    if len(b) != n:
        return None
    return b

def parse_pcap(file_path):
    conns = {}  # main mapping: ConnKey (first direction) -> Connection
    index_map = {}  # maps reverse 4-tuple to primary ConnKey for fast lookup

    with open(file_path, "rb") as f:
        gh = read_exact(f, 24)
        if gh is None:
            raise ValueError("File too short: missing global header")
        magic = gh[0:4]

        # Determine endianness & timestamp resolution
        ts_divisor = 1_000_000.0  # default: microseconds
        if magic == b"\xd4\xc3\xb2\xa1":        # little endian (usec)
            endian = "<"
            ts_divisor = 1_000_000.0
        elif magic == b"\xa1\xb2\xc3\xd4":      # big endian (usec)
            endian = ">"
            ts_divisor = 1_000_000.0
        elif magic == b"\x4d\x3c\xb2\xa1":      # little endian (nsec)
            endian = "<"
            ts_divisor = 1_000_000_000.0
        elif magic == b"\xa1\xb2\x3c\x4d":      # big endian (nsec)
            endian = ">"
            ts_divisor = 1_000_000_000.0
        else:
            raise ValueError("Unsupported pcap magic number (not a classic libpcap file)")

        # Parse the rest of the global header and assert Ethernet link-layer
        version_major, version_minor, thiszone, sigfigs, snaplen, network = struct.unpack(endian + "HHiiii", gh[4:24])
        if network != DLT_EN10MB:
            raise ValueError(f"Unsupported link-layer type {network} (expected Ethernet/DLT_EN10MB=1)")

        while True:
            ph = read_exact(f, 16)
            if ph is None:
                break  # EOF
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", ph)
            pkt_data = read_exact(f, incl_len)
            if pkt_data is None:
                break

            ts = ts_sec + (ts_frac / ts_divisor)

            # Ethernet (with optional single VLAN tag)
            if len(pkt_data) < 14:
                continue
            eth_type = struct.unpack("!H", pkt_data[12:14])[0]
            ip_off = 14
            # Handle single VLAN tag (802.1Q or 802.1ad)
            if eth_type in (ETH_TYPE_8021Q, ETH_TYPE_8021AD):
                if len(pkt_data) < 18:
                    continue
                eth_type = struct.unpack("!H", pkt_data[16:18])[0]
                ip_off = 18
            if eth_type != ETH_TYPE_IPV4:
                continue

            # IPv4
            if len(pkt_data) < ip_off + 20:
                continue
            v_ihl = pkt_data[ip_off]
            version = (v_ihl >> 4) & 0xF
            ihl = (v_ihl & 0xF) * 4
            if version != 4 or ihl < 20:
                continue
            total_len = struct.unpack("!H", pkt_data[ip_off + 2: ip_off + 4])[0]
            protocol = pkt_data[ip_off + 9]
            if protocol != 6:  # TCP
                continue

            # Skip fragmented IPv4 (no reassembly)
            frag_field = struct.unpack("!H", pkt_data[ip_off + 6: ip_off + 8])[0]
            mf_set = (frag_field & 0x2000) != 0
            frag_off = (frag_field & 0x1FFF)
            if mf_set or frag_off != 0:
                continue

            src_ip_bytes = pkt_data[ip_off + 12: ip_off + 16]
            dst_ip_bytes = pkt_data[ip_off + 16: ip_off + 20]
            src_ip = ".".join(str(b) for b in src_ip_bytes)
            dst_ip = ".".join(str(b) for b in dst_ip_bytes)

            # Sanity: ensure we have the entire IPv4 packet captured
            # We'll still try parsing TCP if header is present
            # (incl_len may be < total_len due to snaplen)
            tcp_off = ip_off + ihl
            if len(pkt_data) < tcp_off + 20:
                continue

            # Unpack the fixed 20-byte TCP header
            try:
                src_port, dst_port, seq, ack, off_res_flags, window, checksum, urg_ptr = struct.unpack(
                    "!HHLLHHHH", pkt_data[tcp_off: tcp_off + 20]
                )
            except struct.error:
                continue

            data_offset = (off_res_flags >> 12) & 0xF
            tcp_hdr_len = data_offset * 4
            if tcp_hdr_len < 20 or len(pkt_data) < tcp_off + tcp_hdr_len:
                continue

            flags = off_res_flags & 0x01FF  # lower 9 bits carry flags

            # Compute TCP payload length using IP total length when possible
            if total_len >= ihl + tcp_hdr_len:
                tcp_payload_len = max(0, total_len - ihl - tcp_hdr_len)
            else:
                tcp_payload_len = 0

            # Associate with a connection-
            fwd = ConnKey(src_ip, src_port, dst_ip, dst_port)
            rev = ConnKey(dst_ip, dst_port, src_ip, src_port)

            # Try fast path: same direction seen before
            conn = conns.get(fwd)
            if conn is None:
                # reverse mapping known?
                k = index_map.get(fwd)  # if we previously mapped this 4-tuple as reverse
                if k is not None:
                    conn = conns.get(k)
                if conn is None:
                    # New connection: initialize
                    first_is_syn = bool(flags & TCP_FLAG_SYN)
                    conn = Connection(fwd, ts, first_is_syn)
                    conns[fwd] = conn
                    index_map[rev] = fwd

            # Update this connection with the packet
            conn.add_packet(
                ts=ts,
                src_ip=src_ip, src_port=src_port,
                dst_ip=dst_ip, dst_port=dst_port,
                flags=flags,
                data_len=tcp_payload_len,
                window=window,
                seq=seq, ack=ack,
            )

    return conns

# Reporting
def print_report(conns):
    # A) Total number of connections
    print("A) The total number of connections: {}".format(len(conns)))

    # B) Connections' details
    print("\nB) Connections' details:\n")
    # Deterministic ordering for readability
    for idx, (k, c) in enumerate(sorted(conns.items(), key=lambda kv: (kv[0].src_ip, kv[0].src_port, kv[0].dst_ip, kv[0].dst_port)), start=1):
        print(f"Connection {idx}:")
        print(f"Source address: {c.a_ip}")
        print(f"Destination address: {c.b_ip}")
        print(f"Source Port: {c.a_port}")
        print(f"Destination Port: {c.b_port}")
        print(f"Status: {c.status_string()}" )

        if c.is_complete():
            print(f"Start Time: {fmt_float(c.start_time)} s")
            print(f"End Time: {fmt_float(c.end_time)} s")
            print(f"Duration: {fmt_float(c.duration())} s")
            print(f"Number of packets sent from Source to Destination: {c.packets_a2b}")
            print(f"Number of packets sent from Destination to Source: {c.packets_b2a}")
            print(f"Total number of packets: {c.total_pkts()}")
            print(f"Number of data bytes sent from Source to Destination: {c.bytes_a2b}")
            print(f"Number of data bytes sent from Destination to Source: {c.bytes_b2a}")
            print(f"Total number of data bytes: {c.total_bytes()}" )

        print("\nEND\n")

    # C) General
    complete_conns = [c for c in conns.values() if c.is_complete()]
    num_complete = len(complete_conns)
    num_resets = sum(1 for c in conns.values() if c.rst_seen)

    # Open at capture end: If a TCP connection has data AFTER any FIN, consider OPEN
    num_open_at_end = sum(1 for c in conns.values() if c.data_after_fin)

    # Established before capture (only among complete connections)
    num_pre_established_complete = sum(1 for c in complete_conns if c.pre_established)

    print("C) General")
    print(f"Total number of complete TCP connections: {num_complete}")
    print(f"Number of reset TCP connections: {num_resets}")
    print(f"Number of TCP connections that were still open when the trace capture ended: {num_open_at_end}")
    print(f"The number of TCP connections established before the capture started: {num_pre_established_complete}\n" )

    # D) Complete TCP connections (statistics)
    print("D) Complete TCP connections:\n")
    durations = [c.duration() for c in complete_conns]
    pkts_both = [c.total_pkts() for c in complete_conns]
    # Window sizes: flatten from complete connections
    all_windows = []
    for c in complete_conns:
        all_windows.extend(c.window_sizes)
    # RTT samples: flatten
    all_rtt = []
    for c in complete_conns:
        all_rtt.extend(c.rtt_samples)

    d_min, d_mean, d_max = min_mean_max(durations)
    rtt_min, rtt_mean, rtt_max = min_mean_max(all_rtt)
    pk_min, pk_mean, pk_max = min_mean_max(pkts_both)
    win_min, win_mean, win_max = min_mean_max(all_windows)

    print(f"Minimum time duration: {n_or_na(d_min)} s")
    print(f"Mean time duration: {n_or_na(d_mean)} s")
    print(f"Maximum time duration: {n_or_na(d_max)} s\n")

    print(f"Minimum RTT value: {n_or_na(rtt_min)} s")
    print(f"Mean RTT value: {n_or_na(rtt_mean)} s")
    print(f"Maximum RTT value: {n_or_na(rtt_max)} s\n")

    print(f"Minimum number of packets including both send/received: {n_or_na(pk_min)}")
    print(f"Mean number of packets including both send/received: {n_or_na(pk_mean)}")
    print(f"Maximum number of packets including both send/received: {n_or_na(pk_max)}\n")

    print(f"Minimum receive window size including both send/received: {n_or_na(win_min)}")
    print(f"Mean receive window size including both send/received: {n_or_na(win_mean)}")
    print(f"Maximum receive window size including both send/received: {n_or_na(win_max)}")

def main():
    if len(sys.argv) != 2:
        print("Error while parsing arguments")
        sys.exit(1)
    path = sys.argv[1]
    try:
        conns = parse_pcap(path)
    except Exception as e:
        print(f"Error while parsing '{path}': {e}")
        sys.exit(2)
    print_report(conns)

if __name__ == "__main__":
    main()
