#!/usr/bin/env python3
import argparse
import os
import select
import socket
import struct
import time


STUN_MAGIC_COOKIE = 0x2112A442
STUN_SERVER = ("stun.l.google.com", 19302)


def stun_binding(sock, server):
    transaction_id = os.urandom(12)
    request = struct.pack("!HHI12s", 0x0001, 0, STUN_MAGIC_COOKIE, transaction_id)
    sock.settimeout(3)
    sock.sendto(request, server)

    while True:
        data, source = sock.recvfrom(2048)
        if source[0] != socket.gethostbyname(server[0]) or len(data) < 20:
            continue

        msg_type, msg_len, cookie, response_id = struct.unpack("!HHI12s", data[:20])
        if msg_type != 0x0101 or cookie != STUN_MAGIC_COOKIE:
            continue
        if response_id != transaction_id:
            continue

        offset = 20
        end = min(len(data), 20 + msg_len)
        while offset + 4 <= end:
            attr_type, attr_len = struct.unpack("!HH", data[offset : offset + 4])
            value = data[offset + 4 : offset + 4 + attr_len]

            if attr_type == 0x0020 and len(value) >= 8 and value[1] == 0x01:
                port = struct.unpack("!H", value[2:4])[0] ^ (STUN_MAGIC_COOKIE >> 16)
                encoded_ip = struct.unpack("!I", value[4:8])[0]
                ip = socket.inet_ntoa(struct.pack("!I", encoded_ip ^ STUN_MAGIC_COOKIE))
                return ip, port

            if attr_type == 0x0001 and len(value) >= 8 and value[1] == 0x01:
                port = struct.unpack("!H", value[2:4])[0]
                return socket.inet_ntoa(value[4:8]), port

            offset += 4 + ((attr_len + 3) & ~3)

        raise RuntimeError("STUN response contains no IPv4 mapped address")


def quoted_udp_matches(packet, local_port, target_ip):
    if len(packet) < 28:
        return False, False

    outer_ihl = (packet[0] & 0x0F) * 4
    if len(packet) < outer_ihl + 8 + 20:
        return False, False

    icmp_type = packet[outer_ihl]
    inner = outer_ihl + 8
    inner_ihl = (packet[inner] & 0x0F) * 4
    udp = inner + inner_ihl
    if len(packet) < udp + 4 or packet[inner + 9] != socket.IPPROTO_UDP:
        return False, False

    quoted_source_ip = socket.inet_ntoa(packet[inner + 12 : inner + 16])
    quoted_dest_ip = socket.inet_ntoa(packet[inner + 16 : inner + 20])
    quoted_source_port = struct.unpack("!H", packet[udp : udp + 2])[0]
    matches = (
        quoted_source_port == local_port
        and quoted_dest_ip == target_ip
        and quoted_source_ip != "0.0.0.0"
    )
    return matches, icmp_type == 3


def traceroute(sock, target, max_hops, timeout, base_port):
    target_ip = socket.gethostbyname(target)
    local_port = sock.getsockname()[1]

    try:
        icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except PermissionError as exc:
        raise SystemExit("raw ICMP receive requires root: run with sudo") from exc

    print(f"traceroute to {target} ({target_ip}), UDP source port {local_port}")
    for ttl in range(1, max_hops + 1):
        destination_port = base_port + ttl
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        started = time.monotonic()
        sock.sendto(struct.pack("!I", ttl), (target_ip, destination_port))
        deadline = started + timeout

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"{ttl:2d}  *")
                break

            ready, _, _ = select.select([icmp_sock], [], [], remaining)
            if not ready:
                print(f"{ttl:2d}  *")
                break

            packet, peer = icmp_sock.recvfrom(65535)
            matches, destination_reached = quoted_udp_matches(
                packet, local_port, target_ip
            )
            if not matches:
                continue

            elapsed_ms = (time.monotonic() - started) * 1000
            print(f"{ttl:2d}  {peer[0]:15s}  {elapsed_ms:.1f} ms")
            if destination_reached or peer[0] == target_ip:
                return
            break


def main():
    parser = argparse.ArgumentParser(
        description="Use one UDP socket for Google STUN and UDP traceroute."
    )
    parser.add_argument("target", help="public hostname or IPv4 address")
    parser.add_argument("--max-hops", type=int, default=30)
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--base-port", type=int, default=33434)
    args = parser.parse_args()
    if not 1 <= args.base_port <= 65535 - args.max_hops:
        parser.error("base-port plus max-hops must stay within 1..65535")
    if args.max_hops < 1:
        parser.error("max-hops must be positive")
    if args.timeout <= 0:
        parser.error("timeout must be positive")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    external_ip, external_port = stun_binding(sock, STUN_SERVER)
    print(f"STUN mapping: {external_ip}:{external_port}")
    traceroute(sock, args.target, args.max_hops, args.timeout, args.base_port)


if __name__ == "__main__":
    main()
