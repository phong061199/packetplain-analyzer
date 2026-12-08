"""
Pure-Python fallback parser for standard libpcap (.pcap) files.

Produces layer dictionaries compatible with `explainer.explain_ek_packet`
so users can inspect .pcap files even on machines without Wireshark/tshark.
"""

from __future__ import annotations

import socket
import struct
from typing import Any


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ipv4(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET, raw)


def _parse_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen: set[int] = set()
    while offset < len(buf):
        if offset in seen:
            break
        seen.add(offset)
        length = buf[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0 and offset + 1 < len(buf):
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig_next = offset + 2
            jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(buf[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), orig_next


def _parse_tls_sni(payload: bytes) -> str:
    """Extract SNI hostname from a TLS ClientHello if present."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return ""
    try:
        idx = 5 + 4 + 2 + 32  # Handshake header + version + random
        if idx >= len(payload):
            return ""
        sess_len = payload[idx]
        idx += 1 + sess_len
        if idx + 2 > len(payload):
            return ""
        cipher_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cipher_len
        if idx >= len(payload):
            return ""
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return ""
        ext_total = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + ext_total)
        while idx + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0 and idx + 5 <= end:
                name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                return payload[idx + 5 : idx + 5 + name_len].decode("utf-8", errors="replace")
            idx += ext_len
    except (IndexError, struct.error):
        return ""
    return ""


def parse_pcap_bytes(data: bytes) -> list[dict[str, Any]]:
    """Parse raw `.pcap` file bytes into tshark-ek-compatible layer dicts."""
    if len(data) < 24:
        raise ValueError("Tệp quá nhỏ để là định dạng PCAP hợp lệ.")

    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("Chỉ hỗ trợ đọc dự phòng tệp .pcap chuẩn khi không có tshark.")

    ns_res = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    _, _, _, _, _, _, link_type = struct.unpack(endian + "IHHiIII", data[:24])
    if link_type != 1:
        raise ValueError(f"Link type {link_type} chưa hỗ trợ ở chế độ dự phòng.")

    offset = 24
    packets: list[dict[str, Any]] = []
    first_ts: float | None = None
    prev_ts: float | None = None
    num = 0

    while offset + 16 <= len(data):
        ts_sec, ts_sub, cap_len, orig_len = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        pkt_data = data[offset : offset + cap_len]
        offset += cap_len
        if len(pkt_data) < 14:
            continue

        num += 1
        ts = ts_sec + (ts_sub / 1e9 if ns_res else ts_sub / 1e6)
        if first_ts is None:
            first_ts = ts
        delta = (ts - prev_ts) if prev_ts is not None else 0.0
        prev_ts = ts

        layers: dict[str, Any] = {
            "frame": {
                "frame_frame_number": str(num),
                "frame_frame_len": str(orig_len),
                "frame_frame_time_relative": f"{ts - first_ts:.6f}",
                "frame_frame_time_delta": f"{delta:.6f}",
                "frame_frame_protocols": "eth",
            }
        }
        dst_mac = _mac(pkt_data[0:6])
        src_mac = _mac(pkt_data[6:12])
        eth_type = struct.unpack("!H", pkt_data[12:14])[0]
        layers["eth"] = {"eth_eth_src": src_mac, "eth_eth_dst": dst_mac, "eth_eth_type": str(eth_type)}

        body = pkt_data[14:]
        if eth_type == 0x0806 and len(body) >= 28:
            opcode = struct.unpack("!H", body[6:8])[0]
            layers["frame"]["frame_frame_protocols"] = "eth:arp"
            layers["arp"] = {
                "arp_arp_opcode": str(opcode),
                "arp_arp_src_proto_ipv4": _ipv4(body[14:18]),
                "arp_arp_dst_proto_ipv4": _ipv4(body[24:28]),
            }
        elif eth_type == 0x0800 and len(body) >= 20:
            ihl = (body[0] & 0x0F) * 4
            ttl = body[8]
            proto = body[9]
            ip_src = _ipv4(body[12:16])
            ip_dst = _ipv4(body[16:20])
            layers["ip"] = {"ip_ip_src": ip_src, "ip_ip_dst": ip_dst, "ip_ip_ttl": str(ttl), "ip_ip_proto": str(proto)}
            l4 = body[ihl:]

            if proto == 1 and len(l4) >= 4:
                layers["frame"]["frame_frame_protocols"] = "eth:ip:icmp"
                layers["icmp"] = {"icmp_icmp_type": str(l4[0]), "icmp_icmp_code": str(l4[1])}
            elif proto == 6 and len(l4) >= 20:
                sport, dport, seq, ack_n, offset_flags, win = struct.unpack("!HHIIHH", l4[:16])
                doff = ((offset_flags >> 12) & 0x0F) * 4
                flags = offset_flags & 0x3F
                payload = l4[doff:]
                layers["frame"]["frame_frame_protocols"] = "eth:ip:tcp"
                layers["tcp"] = {
                    "tcp_tcp_srcport": str(sport),
                    "tcp_tcp_dstport": str(dport),
                    "tcp_tcp_len": str(len(payload)),
                    "tcp_tcp_window_size": str(win),
                    "tcp_tcp_flags_fin": bool(flags & 0x01),
                    "tcp_tcp_flags_syn": bool(flags & 0x02),
                    "tcp_tcp_flags_reset": bool(flags & 0x04),
                    "tcp_tcp_flags_push": bool(flags & 0x08),
                    "tcp_tcp_flags_ack": bool(flags & 0x10),
                    "tcp_tcp_flags_str": f"0x{flags:02x}",
                }
                if (sport == 443 or dport == 443) and payload:
                    if payload[0] in (0x14, 0x15, 0x16, 0x17):
                        layers["frame"]["frame_frame_protocols"] = "eth:ip:tcp:tls"
                        sni = _parse_tls_sni(payload)
                        tls_dict: dict[str, Any] = {"tls_tls_record_content_type": str(payload[0])}
                        if payload[0] == 0x16 and len(payload) > 5:
                            tls_dict["tls_tls_handshake_type"] = str(payload[5])
                        if sni:
                            tls_dict["tls_tls_handshake_extensions_server_name"] = sni
                        if payload[0] == 0x17:
                            tls_dict["tls_tls_app_data"] = "1"
                        layers["tls"] = tls_dict
                elif (sport == 80 or dport == 80) and payload:
                    text = payload[:200].decode("utf-8", errors="ignore")
                    first_line = text.split("\r\n", 1)[0]
                    parts = first_line.split(" ")
                    if len(parts) >= 2 and parts[0] in ("GET", "POST", "PUT", "DELETE", "HEAD"):
                        layers["frame"]["frame_frame_protocols"] = "eth:ip:tcp:http"
                        layers["http"] = {"http_http_request_method": parts[0], "http_http_request_uri": parts[1]}
                    elif first_line.startswith("HTTP/") and len(parts) >= 2:
                        layers["frame"]["frame_frame_protocols"] = "eth:ip:tcp:http"
                        layers["http"] = {"http_http_response_code": parts[1]}
            elif proto == 17 and len(l4) >= 8:
                sport, dport, ulen = struct.unpack("!HHH", l4[:6])
                payload = l4[8:]
                layers["frame"]["frame_frame_protocols"] = "eth:ip:udp"
                layers["udp"] = {"udp_udp_srcport": str(sport), "udp_udp_dstport": str(dport), "udp_udp_length": str(ulen)}
                if (sport == 53 or dport == 53 or sport == 5353 or dport == 5353) and len(payload) >= 12:
                    dns_flags = struct.unpack("!H", payload[2:4])[0]
                    is_resp = bool(dns_flags & 0x8000)
                    rcode = dns_flags & 0x000F
                    qname, q_end = _parse_dns_name(payload, 12)
                    qtype = struct.unpack("!H", payload[q_end : q_end + 2])[0] if q_end + 2 <= len(payload) else 1
                    layers["frame"]["frame_frame_protocols"] = "eth:ip:udp:dns"
                    layers["dns"] = {
                        "dns_dns_flags_response": is_resp,
                        "dns_dns_flags_rcode": str(rcode),
                        "dns_dns_qry_name": qname,
                        "dns_dns_qry_type": str(qtype),
                    }

        packets.append({"layers": layers})
    return packets
