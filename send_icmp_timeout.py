#!/usr/bin/env python3
import argparse
import socket
import struct


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def route_local_ip(target_ip):
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect((target_ip, 9))
        return probe.getsockname()[0]
    finally:
        probe.close()


def ipv4_header(source_ip, dest_ip, payload_length):
    version_ihl = (4 << 4) | 5
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        0,
        20 + payload_length,
        0,
        0,
        64,
        socket.IPPROTO_UDP,
        0,
        socket.inet_aton(source_ip),
        socket.inet_aton(dest_ip),
    )
    header_sum = checksum(header)
    return header[:10] + struct.pack("!H", header_sum) + header[12:]


def udp_header(source_ip, dest_ip, source_port, dest_port):
    payload = b""
    length = 8 + len(payload)
    header = struct.pack("!HHHH", source_port, dest_port, length, 0)
    pseudo = (
        socket.inet_aton(source_ip)
        + socket.inet_aton(dest_ip)
        + struct.pack("!BBH", 0, socket.IPPROTO_UDP, length)
    )
    udp_sum = checksum(pseudo + header + payload) or 0xFFFF
    return struct.pack("!HHHH", source_port, dest_port, length, udp_sum)


def main():
    parser = argparse.ArgumentParser(
        description="Send ICMP Time Exceeded with a quoted IPv4/UDP packet."
    )
    parser.add_argument("target", help="outer ICMP destination as public IPv4:port")
    parser.add_argument(
        "--quoted-dst-ip",
        help="quoted UDP destination; defaults to the local route address",
    )
    parser.add_argument("--quoted-dst-port", type=int, default=40000)
    args = parser.parse_args()

    target_ip, separator, port_text = args.target.rpartition(":")
    if not separator:
        parser.error("target must be IPv4:port")
    try:
        socket.inet_aton(target_ip)
        target_port = int(port_text)
    except (OSError, ValueError):
        parser.error("target must contain a valid IPv4 address and port")
    if not 1 <= target_port <= 65535:
        parser.error("target port must be between 1 and 65535")
    if not 1 <= args.quoted_dst_port <= 65535:
        parser.error("quoted destination port must be between 1 and 65535")

    quoted_dest_ip = args.quoted_dst_ip or route_local_ip(target_ip)
    try:
        socket.inet_aton(quoted_dest_ip)
    except OSError:
        parser.error("quoted destination must be a valid IPv4 address")
    quoted_udp = udp_header(
        target_ip,
        quoted_dest_ip,
        target_port,
        args.quoted_dst_port,
    )
    quoted_ip = ipv4_header(target_ip, quoted_dest_ip, len(quoted_udp))

    # ICMP type 11, code 0: Time To Live exceeded in transit.
    icmp = struct.pack("!BBHI", 11, 0, 0, 0) + quoted_ip + quoted_udp
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]

    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        raise SystemExit("raw ICMP send requires root: run with sudo") from exc

    raw.sendto(icmp, (target_ip, 0))
    print(
        f"sent ICMP Time Exceeded to {target_ip}; "
        f"quoted UDP {target_ip}:{target_port} -> "
        f"{quoted_dest_ip}:{args.quoted_dst_port}"
    )


if __name__ == "__main__":
    main()
