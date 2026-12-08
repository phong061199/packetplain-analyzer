"""
Bilingual Semantic Packet Explanation Engine for PacketPlain.

Transforms raw Wireshark/tshark JSON (`-T ek`) or decoded packet dictionaries
into plain-language explanations (English by default, switchable to Vietnamese)
focused on WHAT each packet is doing, WHO is talking to WHOM, WHY it happened,
and which devices on the same Wi-Fi / VLAN are communicating.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any


def _tr(lang: str, en: str, vi: str) -> str:
    return vi if lang == "vi" else en


# Well-known ports mapped to bilingual (service_name, plain_description)
WELL_KNOWN_PORTS: dict[int, tuple[tuple[str, str], tuple[str, str]]] = {
    20: (("FTP Data Transfer", "Legacy unencrypted file transfer data channel."), ("Truyền dữ liệu tệp FTP", "Kênh truyền tệp tin cũ không mã hóa.")),
    21: (("FTP Control", "Login and folder commands for FTP file servers."), ("Điều khiển tải tệp FTP", "Cổng ra lệnh đăng nhập máy chủ tệp FTP.")),
    22: (("SSH Remote Control", "Encrypted terminal tunnel to manage a server securely."), ("Điều khiển từ xa SSH", "Đường hầm mã hóa để quản trị máy tính từ xa an toàn.")),
    23: (("Telnet (Unencrypted)", "Old remote command protocol with NO encryption."), ("Telnet (Không mã hóa)", "Giao thức điều khiển từ xa cũ, rất dễ bị nghe lén.")),
    25: (("SMTP Email Relay", "Transfers email between mail servers."), ("Gửi thư điện tử SMTP", "Cổng chuyển tiếp email giữa các máy chủ.")),
    53: (("Website Directory (DNS)", "Translates domain names like google.com into IP addresses."), ("Danh bạ tên miền (DNS)", "Dịch tên miền dễ nhớ sang địa chỉ IP.")),
    67: (("Network IP Server (DHCP)", "Router replies to assign an IP address to a device."), ("Máy chủ cấp IP (DHCP)", "Router trả lời để cấp địa chỉ mạng tự động.")),
    68: (("Network IP Request (DHCP)", "A joining device asks the router for an IP address."), ("Thiết bị xin IP (DHCP)", "Thiết bị mới vào mạng đang xin cấp địa chỉ IP.")),
    80: (("Unencrypted Web (HTTP)", "Standard web traffic sent in plain text without a security lock."), ("Web không mã hóa (HTTP)", "Truy cập web thường — dữ liệu truyền trần, dễ bị xem trộm.")),
    123: (("Clock Sync (NTP)", "Keeps your computer clock accurate automatically."), ("Đồng bộ đồng hồ (NTP)", "Giúp máy tính tự động chỉnh đúng giờ chuẩn.")),
    161: (("Network Monitor (SNMP)", "Checks health of routers, switches, or printers."), ("Giám sát thiết bị (SNMP)", "Hỏi thăm tình trạng router, switch, máy in.")),
    443: (("Secure Web (HTTPS)", "Encrypted web or app traffic protected by a security lock."), ("Web bảo mật (HTTPS)", "Truy cập web hoặc ứng dụng có ổ khóa mã hóa bảo vệ.")),
    445: (("Local File Sharing (SMB)", "Shares folders and printers between Windows devices on LAN."), ("Chia sẻ tệp LAN (SMB)", "Chia sẻ thư mục hoặc máy in trong mạng nội bộ.")),
    853: (("Private DNS (DoT/DoQ)", "Encrypted domain lookup so others cannot see which sites you visit."), ("Tra tên miền riêng tư", "Tra cứu tên miền có mã hóa bảo mật.")),
    1900: (("Smart Device Discovery (SSDP)", "Finds smart TVs, speakers, and Chromecast on the same Wi-Fi."), ("Tìm thiết bị giải trí (SSDP)", "Tự động dò tìm TV thông minh, loa, Chromecast trong mạng.")),
    3389: (("Windows Remote Desktop", "Controls another Windows PC screen remotely."), ("Điều khiển màn hình Windows", "Kết nối Remote Desktop điều khiển máy từ xa.")),
    5353: (("Local Device Finder (mDNS)", "Finds printers, AirPlay, and local devices without a central server."), ("Tìm thiết bị trong nhà (mDNS)", "Tự động tìm máy in, AirPlay, thiết bị cùng Wi-Fi.")),
    5355: (("Windows LAN Name Lookup", "Windows asks nearby PCs on the same network for their names."), ("Tìm tên máy Windows nội bộ", "Windows hỏi tên các máy tính khác trong cùng mạng LAN.")),
    7844: (("Cloudflare Secure Tunnel", "Encrypted tunnel connection managed by Cloudflare."), ("Đường hầm bảo mật Cloudflare", "Kết nối đường hầm mạng được mã hóa qua Cloudflare.")),
    8080: (("Alternate Web / Proxy", "Secondary web port often used for local apps or proxies."), ("Web phụ / Proxy", "Cổng web phụ thường dùng cho ứng dụng nội bộ.")),
}

DNS_TYPES: dict[str, tuple[str, str]] = {
    "1": ("IPv4 address (A record)", "địa chỉ IPv4 (bản ghi A)"),
    "2": ("name server (NS)", "máy chủ tên miền (NS)"),
    "5": ("alias name (CNAME)", "tên chuyển tiếp (CNAME)"),
    "12": ("reverse name lookup (PTR)", "tra ngược tên từ địa chỉ (PTR)"),
    "15": ("mail server (MX)", "máy chủ nhận email (MX)"),
    "16": ("text verification (TXT)", "thông tin xác thực văn bản (TXT)"),
    "28": ("IPv6 address (AAAA record)", "địa chỉ IPv6 (bản ghi AAAA)"),
    "65": ("fast HTTPS connection info", "cấu hình kết nối web nhanh HTTPS"),
}

DNS_RCODES: dict[str, tuple[tuple[str, str], str]] = {
    "0": (("Success", "Thành công"), "safe"),
    "1": (("Malformed question", "Lỗi định dạng câu hỏi"), "warn"),
    "2": (("DNS server failure", "Máy chủ DNS gặp sự cố"), "warn"),
    "3": (("Domain does NOT exist", "Tên miền KHÔNG tồn tại"), "warn"),
    "4": (("Unsupported query", "Máy chủ không hỗ trợ kiểu hỏi này"), "warn"),
    "5": (("Query refused", "Máy chủ từ chối trả lời"), "danger"),
}

PROTOCOL_COLORS: dict[str, str] = {
    "dns": "#38BDF8",
    "web_secure": "#22C55E",
    "web_plain": "#F59E0B",
    "handshake": "#A78BFA",
    "lan": "#2DD4BF",
    "control": "#94A3B8",
    "warning": "#EF4444",
    "other": "#64748B",
}


def _first(val: Any, default: Any = None) -> Any:
    if isinstance(val, list):
        return val[0] if val else default
    return val if val is not None else default


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _get_layer(layers: Any, *names: str) -> dict[str, Any]:
    """Safely extract a protocol layer dictionary from tshark -T ek JSON.

    tshark `-T ek` emits a list of dicts when multiple PDUs of the same protocol
    (for example multiple TLS records or QUIC frames) appear in a single frame.
    Merge list entries into one dictionary so callers never fail with
    `AttributeError: 'list' object has no attribute 'get'`.
    """
    if not isinstance(layers, dict):
        return {}
    for name in names:
        val = layers.get(name)
        if not val:
            continue
        if isinstance(val, dict):
            return val
        if isinstance(val, list):
            merged: dict[str, Any] = {}
            for item in val:
                if not isinstance(item, dict):
                    continue
                for k, v in item.items():
                    if k not in merged:
                        merged[k] = v
                    else:
                        existing = merged[k]
                        if isinstance(existing, list):
                            if isinstance(v, list):
                                existing.extend(v)
                            else:
                                existing.append(v)
                        else:
                            merged[k] = [existing, *(v if isinstance(v, list) else [v])]
            if merged:
                return merged
    return {}


def _to_int(val: Any, default: int = 0) -> int:
    try:
        v = _first(val)
        if isinstance(v, bool):
            return int(v)
        if isinstance(v, str) and v.startswith("0x"):
            return int(v, 16)
        return int(float(v))
    except (TypeError, ValueError):
        return default


def _to_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(_first(val))
    except (TypeError, ValueError):
        return default


def _to_bool(val: Any) -> bool:
    v = _first(val)
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes")
    return bool(v)


def _category_label(cat: str, lang: str) -> str:
    labels = {
        "dns": ("Website Lookup", "Tìm địa chỉ web"),
        "web_secure": ("Secure Web & Data", "Web & Dữ liệu bảo mật"),
        "web_plain": ("Unencrypted Web", "Web không mã hóa"),
        "handshake": ("Connection Setup / Close", "Mở / Đóng kết nối"),
        "lan": ("Local Wi-Fi / VLAN", "Mạng nội bộ / VLAN"),
        "control": ("Network Health Check", "Kiểm tra đường truyền"),
        "warning": ("Warning / Issue", "Cảnh báo / Sự cố"),
        "other": ("Other Network Activity", "Hoạt động mạng khác"),
    }
    en, vi = labels.get(cat, ("Other", "Khác"))
    return _tr(lang, en, vi)


def _format_size_human(byte_len: int, lang: str) -> str:
    if byte_len <= 0:
        return _tr(lang, "No payload", "Không có dữ liệu")
    if byte_len <= 74:
        return _tr(lang, f"Tiny control signal (~{byte_len} bytes)", f"Tín hiệu rất nhỏ (~{byte_len} byte)")
    if byte_len < 300:
        return _tr(lang, f"Small message (~{byte_len} bytes)", f"Gói nhỏ (~{byte_len} byte)")
    if byte_len < 1000:
        return _tr(lang, f"Medium packet (~{byte_len} bytes)", f"Gói vừa (~{byte_len} byte)")
    kb = byte_len / 1024.0
    return _tr(lang, f"Large data chunk (~{kb:.1f} KB)", f"Gói lớn (~{kb:.1f} KB)")


def _format_delta_human(delta_sec: float, lang: str) -> str:
    if delta_sec <= 0.0001:
        return _tr(lang, "Instant", "Tức thì")
    ms = delta_sec * 1000.0
    if ms < 1.0:
        return _tr(lang, f"Ultra-fast (+{ms:.2f} ms)", f"Siêu nhanh (+{ms:.2f} ms)")
    if ms < 50.0:
        return _tr(lang, f"Fast (+{ms:.1f} ms)", f"Nhanh (+{ms:.1f} ms)")
    if ms < 250.0:
        return _tr(lang, f"Normal (+{ms:.0f} ms)", f"Bình thường (+{ms:.0f} ms)")
    if ms < 1000.0:
        return _tr(lang, f"Slightly slow (+{ms:.0f} ms)", f"Hơi chậm (+{ms:.0f} ms)")
    return _tr(lang, f"Long wait (+{delta_sec:.2f}s)", f"Chờ lâu (+{delta_sec:.2f} giây)")


def _classify_ip(ip_str: str, lang: str) -> tuple[str, str]:
    if not ip_str:
        return ("unknown", _tr(lang, "No IP address yet", "Chưa có địa chỉ IP"))
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return ("unknown", ip_str)

    if addr.is_loopback:
        return ("loopback", _tr(lang, "Inside this computer only (Loopback)", "Nội bộ chính máy tính này"))
    if addr.is_multicast:
        return ("multicast", _tr(lang, "Group broadcast (Multicast — sent to listening devices)", "Phát nhóm (gửi cho nhiều thiết bị cùng nghe)"))
    if ip_str == "255.255.255.255" or ip_str.endswith(".255"):
        return ("broadcast", _tr(lang, "Whole Wi-Fi / VLAN megaphone (Broadcast)", "Loa phóng thanh toàn mạng Wi-Fi / VLAN"))
    if addr.is_link_local:
        return ("link_local", _tr(lang, "Auto-assigned local address", "Địa chỉ tự động nội bộ"))
    if addr.is_private:
        return ("private", _tr(lang, "Local Wi-Fi / VLAN network", "Mạng nội bộ Wi-Fi / VLAN"))
    return ("public", _tr(lang, "Public Internet", "Mạng Internet công cộng"))


def _describe_ttl(ttl: int, is_ipv6: bool, lang: str) -> str:
    if ttl <= 0:
        return _tr(lang, "Hop limit reached (0)", "Hết lượt đi tiếp")
    if ttl in (64, 128, 255):
        return _tr(lang, f"Fresh packet (can cross up to {ttl} routers)", f"Mới xuất phát (còn qua được tối đa {ttl} trạm)")
    if ttl > 128:
        return _tr(lang, f"{ttl} router hops remaining (~{255 - ttl} crossed)", f"Còn qua được {ttl} trạm (đã đi ~{255 - ttl} trạm)")
    if ttl > 64:
        return _tr(lang, f"{ttl} router hops remaining (~{128 - ttl} crossed)", f"Còn qua được {ttl} trạm (đã đi ~{128 - ttl} trạm)")
    return _tr(lang, f"{ttl} router hops remaining (~{64 - ttl} crossed)", f"Còn qua được {ttl} trạm (đã đi ~{64 - ttl} trạm)")


def _port_meaning(port: int, lang: str) -> tuple[str, str]:
    if port in WELL_KNOWN_PORTS:
        en_pair, vi_pair = WELL_KNOWN_PORTS[port]
        return vi_pair if lang == "vi" else en_pair
    if port >= 49152:
        return (
            _tr(lang, f"Temporary app port ({port})", f"Cổng tạm thời của ứng dụng ({port})"),
            _tr(lang, "Opened temporarily for this session.", "Hệ điều hành mở ngẫu nhiên riêng cho phiên này."),
        )
    if port >= 1024:
        return (
            _tr(lang, f"App port ({port})", f"Cổng ứng dụng ({port})"),
            _tr(lang, "Used by a user app or background service.", "Dành cho phần mềm hoặc dịch vụ riêng."),
        )
    return (
        _tr(lang, f"System port ({port})", f"Cổng hệ thống ({port})"),
        _tr(lang, "Reserved system service port.", "Cổng chuẩn dành riêng cho dịch vụ hệ thống."),
    )


def _well_known_actor(
    ip_str: str,
    ctx: "SessionContext",
    lang: str,
    vendor_hint: str = "",
) -> str:
    if not ip_str:
        return _tr(lang, "Unassigned Device", "Thiết bị chưa có IP")
    if ip_str in ctx.local_ips:
        return _tr(lang, "My Device", "Máy của bạn")
    if ip_str in ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"):
        return _tr(lang, "Google Directory Server", "Máy chủ danh bạ Google")
    if ip_str in ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"):
        return _tr(lang, "Cloudflare Directory Server", "Máy chủ danh bạ Cloudflare")
    if ip_str == "9.9.9.9":
        return _tr(lang, "Quad9 Directory Server", "Máy chủ danh bạ Quad9")
    if ip_str in ctx.ip_to_domain:
        return ctx.ip_to_domain[ip_str]
    if ip_str in ctx.ip_to_hostname:
        return ctx.ip_to_hostname[ip_str]

    kind, _ = _classify_ip(ip_str, lang)
    if kind == "loopback":
        return _tr(lang, "This Computer", "Chính máy tính này")
    if kind == "broadcast":
        return _tr(lang, "Everyone on Wi-Fi / VLAN", "Mọi thiết bị cùng Wi-Fi / VLAN")
    if kind == "multicast":
        if ip_str in ("224.0.0.251", "ff02::fb"):
            return _tr(lang, "Local Device Discovery Group", "Nhóm tìm thiết bị trong nhà")
        if ip_str in ("239.255.255.250", "ff02::c"):
            return _tr(lang, "Smart TV & Speaker Group", "Nhóm TV & Loa thông minh")
        if ip_str in ("224.0.0.252", "ff02::1:3"):
            return _tr(lang, "Windows Local Name Group", "Nhóm tìm tên máy Windows")
        return _tr(lang, f"Device Group ({ip_str})", f"Nhóm thiết bị ({ip_str})")
    if kind == "private":
        if ip_str.endswith(".1") or ip_str.endswith(".254"):
            return _tr(
                lang,
                f"Wi-Fi Router ({vendor_hint})" if vendor_hint else "Wi-Fi Router / Gateway",
                f"Router Wi-Fi ({vendor_hint})" if vendor_hint else "Router Wi-Fi / Cổng mạng",
            )
        return _tr(
            lang,
            f"Nearby Device ({vendor_hint} · {ip_str})" if vendor_hint else f"Other VLAN Device ({ip_str})",
            f"Thiết bị cùng Wi-Fi ({vendor_hint} · {ip_str})" if vendor_hint else f"Thiết bị khác cùng VLAN ({ip_str})",
        )
    return _tr(lang, f"Internet Server ({ip_str})", f"Máy chủ Internet ({ip_str})")


@dataclass
class SessionContext:
    """Tracks DNS resolutions, TLS SNIs, VLAN devices, and flow states."""

    local_ips: set[str] = field(default_factory=set)
    ip_to_domain: dict[str, str] = field(default_factory=dict)
    ip_to_hostname: dict[str, str] = field(default_factory=dict)
    mac_to_vendor: dict[str, str] = field(default_factory=dict)
    flow_labels: dict[str, str] = field(default_factory=dict)
    devices: dict[str, dict[str, Any]] = field(default_factory=dict)
    packet_counter: int = 0

    def reset(self) -> None:
        self.ip_to_domain.clear()
        self.ip_to_hostname.clear()
        self.mac_to_vendor.clear()
        self.flow_labels.clear()
        self.devices.clear()
        self.packet_counter = 0

    def _record_device(self, ip_str: str, mac_str: str, vendor: str, proto_tag: str, hostname: str = "") -> None:
        if not ip_str and not mac_str:
            return
        kind, _ = _classify_ip(ip_str, "en") if ip_str else ("private", "")
        if ip_str and kind not in ("private", "link_local") and ip_str not in self.local_ips:
            return
        if kind in ("broadcast", "multicast", "loopback"):
            return
        if ip_str == "0.0.0.0":
            return

        key = ip_str or mac_str.lower()
        dev = self.devices.get(key)
        if not dev:
            dev = {
                "id": key,
                "ip": ip_str,
                "mac": mac_str,
                "vendor": vendor,
                "hostname": hostname,
                "is_self": ip_str in self.local_ips,
                "is_router": bool(ip_str and (ip_str.endswith(".1") or ip_str.endswith(".254"))),
                "packet_count": 0,
                "protocols": [],
            }
            self.devices[key] = dev

        dev["packet_count"] += 1
        if mac_str and not dev["mac"]:
            dev["mac"] = mac_str
        if vendor and not dev["vendor"]:
            dev["vendor"] = vendor
        if hostname:
            dev["hostname"] = hostname
        if proto_tag and proto_tag not in dev["protocols"]:
            dev["protocols"].append(proto_tag)

    def learn_from_packet(self, layers: dict[str, Any]) -> None:
        eth = _get_layer(layers, "eth")
        src_mac = str(_first(eth.get("eth_eth_src"), "") or "")
        dst_mac = str(_first(eth.get("eth_eth_dst"), "") or "")
        src_vendor = str(_first(eth.get("eth_eth_src_oui_resolved"), "") or "")
        dst_vendor = str(_first(eth.get("eth_eth_dst_oui_resolved"), "") or "")
        if src_mac and src_vendor:
            self.mac_to_vendor[src_mac.lower()] = src_vendor
        if dst_mac and dst_vendor:
            self.mac_to_vendor[dst_mac.lower()] = dst_vendor

        ip_layer = _get_layer(layers, "ip", "ipv6")
        src_ip = str(_first(ip_layer.get("ip_ip_src")) or _first(ip_layer.get("ipv6_ipv6_src")) or "")
        dst_ip = str(_first(ip_layer.get("ip_ip_dst")) or _first(ip_layer.get("ipv6_ipv6_dst")) or "")

        arp = _get_layer(layers, "arp")
        if arp:
            src_ip = src_ip or str(_first(arp.get("arp_arp_src_proto_ipv4"), "") or "")
            dst_ip = dst_ip or str(_first(arp.get("arp_arp_dst_proto_ipv4"), "") or "")

        # Learn IP -> domain from DNS responses
        dns = _get_layer(layers, "dns")
        if dns and _to_bool(dns.get("dns_dns_flags_response")):
            qname = str(_first(dns.get("dns_dns_qry_name"), "") or "")
            if qname:
                for ip_ans in _as_list(dns.get("dns_dns_a")) + _as_list(dns.get("dns_dns_aaaa")):
                    if isinstance(ip_ans, str) and ip_ans:
                        self.ip_to_domain[ip_ans] = qname

        # Learn mDNS / DHCP hostnames of local devices on the VLAN
        mdns = _get_layer(layers, "mdns")
        hostname_hint = ""
        if mdns and _to_bool(mdns.get("dns_dns_flags_response")):
            qname = str(_first(mdns.get("dns_dns_qry_name"), "") or "")
            if qname and src_ip:
                hostname_hint = qname.removesuffix(".local")
                self.ip_to_hostname[src_ip] = hostname_hint

        dhcp = _get_layer(layers, "dhcp", "bootp")
        if dhcp:
            dhcp_host = str(_first(dhcp.get("dhcp_dhcp_option_hostname"), "") or "")
            if dhcp_host and src_ip and src_ip != "0.0.0.0":
                hostname_hint = dhcp_host
                self.ip_to_hostname[src_ip] = dhcp_host

        # Learn IP -> domain from TLS ClientHello SNI or HTTP Host
        tls = _get_layer(layers, "tls")
        sni = str(_first(tls.get("tls_tls_handshake_extensions_server_name"), "") or "")
        if sni and dst_ip:
            self.ip_to_domain[dst_ip] = sni
        http = _get_layer(layers, "http")
        host = str(_first(http.get("http_http_host"), "") or "")
        if host and dst_ip:
            self.ip_to_domain[dst_ip] = host

        frame = _get_layer(layers, "frame")
        proto_last = str(_first(frame.get("frame_frame_protocols"), "network")).split(":")[-1].upper()
        self._record_device(src_ip, src_mac, src_vendor, proto_last, hostname_hint)
        self._record_device(dst_ip, dst_mac, dst_vendor, proto_last)


def explain_ek_packet(raw_doc: dict[str, Any], ctx: SessionContext, lang: str = "en") -> dict[str, Any]:
    """
    Convert a single tshark `-T ek` JSON packet object into a plain-language
    PacketPlain explanation record in `lang` ("en" or "vi").
    """
    lang = "vi" if lang == "vi" else "en"
    layers = raw_doc.get("layers", raw_doc)
    if not isinstance(layers, dict):
        layers = {}
    ctx.learn_from_packet(layers)
    ctx.packet_counter += 1

    frame = _get_layer(layers, "frame")
    eth = _get_layer(layers, "eth")
    vlan = _get_layer(layers, "vlan")
    arp = _get_layer(layers, "arp")
    ip = _get_layer(layers, "ip")
    ipv6 = _get_layer(layers, "ipv6")
    tcp = _get_layer(layers, "tcp")
    udp = _get_layer(layers, "udp")
    icmp = _get_layer(layers, "icmp", "icmpv6")

    pkt_no = _to_int(frame.get("frame_frame_number"), ctx.packet_counter)
    byte_len = _to_int(frame.get("frame_frame_len"), 0)
    delta_sec = _to_float(frame.get("frame_frame_time_delta"), 0.0)
    rel_sec = _to_float(frame.get("frame_frame_time_relative"), 0.0)
    protocols_raw = str(_first(frame.get("frame_frame_protocols"), "") or "")
    time_str = str(_first(frame.get("frame_frame_time_utc"), "") or _first(frame.get("frame_frame_time"), "") or "")
    iface = str(_first(frame.get("frame_frame_interface_description"), "") or _first(frame.get("frame_frame_interface_name"), "") or "")
    vlan_id = _first(vlan.get("vlan_vlan_id"), "")

    src_mac = str(_first(eth.get("eth_eth_src"), "") or "")
    dst_mac = str(_first(eth.get("eth_eth_dst"), "") or "")
    src_vendor = str(_first(eth.get("eth_eth_src_oui_resolved"), "") or ctx.mac_to_vendor.get(src_mac.lower(), "") or "")
    dst_vendor = str(_first(eth.get("eth_eth_dst_oui_resolved"), "") or ctx.mac_to_vendor.get(dst_mac.lower(), "") or "")

    is_ipv6 = bool(ipv6 and not ip)
    ip_src = str(_first(ip.get("ip_ip_src")) or _first(ipv6.get("ipv6_ipv6_src")) or _first(arp.get("arp_arp_src_proto_ipv4")) or "")
    ip_dst = str(_first(ip.get("ip_ip_dst")) or _first(ipv6.get("ipv6_ipv6_dst")) or _first(arp.get("arp_arp_dst_proto_ipv4")) or "")
    ttl = _to_int(ip.get("ip_ip_ttl") or ipv6.get("ipv6_ipv6_hlim"), 0)

    src_port = _to_int(tcp.get("tcp_tcp_srcport") or udp.get("udp_udp_srcport"), 0)
    dst_port = _to_int(tcp.get("tcp_tcp_dstport") or udp.get("udp_udp_dstport"), 0)

    who_from = _well_known_actor(ip_src, ctx, lang, src_vendor) if ip_src else (src_vendor or src_mac or _tr(lang, "Sender Device", "Thiết bị gửi"))
    who_to = _well_known_actor(ip_dst, ctx, lang, dst_vendor) if ip_dst else (dst_vendor or dst_mac or _tr(lang, "Receiver Device", "Thiết bị nhận"))

    # Determine whether this packet involves other devices on the Wi-Fi / VLAN (not just this host)
    involves_other_vlan = bool(
        (ip_src and ip_src not in ctx.local_ips and _classify_ip(ip_src, lang)[0] in ("private", "link_local"))
        or (ip_dst and ip_dst not in ctx.local_ips and _classify_ip(ip_dst, lang)[0] in ("private", "link_local", "broadcast", "multicast"))
    )

    direction = "local"
    if ip_src in ctx.local_ips and ip_dst not in ctx.local_ips:
        direction = "outbound"
    elif ip_dst in ctx.local_ips and ip_src not in ctx.local_ips:
        direction = "inbound"
    elif ip_dst.endswith(".255") or ip_dst == "255.255.255.255" or dst_mac.lower() == "ff:ff:ff:ff:ff:ff":
        direction = "broadcast"

    flow_id = _build_flow_id(ip_src, ip_dst, src_port, dst_port, tcp, udp, arp, icmp, _get_layer(layers, "dns", "mdns"))

    interp = _interpret_packet(
        lang=lang,
        layers=layers,
        protocols_raw=protocols_raw,
        byte_len=byte_len,
        who_from=who_from,
        who_to=who_to,
        ip_src=ip_src,
        ip_dst=ip_dst,
        src_port=src_port,
        dst_port=dst_port,
        src_mac=src_mac,
        ctx=ctx,
    )

    target_domain = ctx.ip_to_domain.get(ip_dst) or ctx.ip_to_domain.get(ip_src)
    if flow_id not in ctx.flow_labels:
        ctx.flow_labels[flow_id] = interp["flow_title"]
    elif target_domain and target_domain not in ctx.flow_labels[flow_id]:
        ctx.flow_labels[flow_id] = f"{ctx.flow_labels[flow_id]} ({target_domain})"

    explained_layers = _build_explained_layers(
        lang=lang,
        layers=layers,
        interp=interp,
        is_ipv6=is_ipv6,
        ip_src=ip_src,
        ip_dst=ip_dst,
        ttl=ttl,
        tcp=tcp,
        udp=udp,
        src_port=src_port,
        dst_port=dst_port,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_vendor=src_vendor,
        dst_vendor=dst_vendor,
        byte_len=byte_len,
    )

    return {
        "id": pkt_no,
        "time_relative": round(rel_sec, 4),
        "time_utc": time_str,
        "delta_human": _format_delta_human(delta_sec, lang),
        "delta_ms": round(delta_sec * 1000.0, 2),
        "interface": iface or _tr(lang, "Default Network", "Mạng mặc định"),
        "vlan_id": str(vlan_id) if vlan_id else "",
        "involves_other_vlan": involves_other_vlan,
        "category": interp["category"],
        "category_label": _category_label(interp["category"], lang),
        "color": PROTOCOL_COLORS.get(interp["category"], "#64748B"),
        "protocol_badge": interp["protocol_badge"],
        "headline": interp["headline"],
        "plain_summary": interp["plain_summary"],
        "who_from": who_from,
        "who_to": who_to,
        "direction": direction,
        "size_human": _format_size_human(byte_len, lang),
        "byte_len": byte_len,
        "flow_id": flow_id,
        "flow_label": ctx.flow_labels[flow_id],
        "security": interp["security"],
        "story": {
            "title": interp["headline"],
            "what_happened": interp["what_happened"],
            "analogy": interp["analogy"],
            "next_expected": interp["next_expected"],
        },
        "layers": explained_layers,
        "wireshark_equiv": interp["wireshark_equiv"],
    }


def _build_flow_id(
    ip_src: str,
    ip_dst: str,
    src_port: int,
    dst_port: int,
    tcp: dict[str, Any],
    udp: dict[str, Any],
    arp: dict[str, Any],
    icmp: dict[str, Any],
    dns: dict[str, Any],
) -> str:
    if tcp and _first(tcp.get("tcp_tcp_stream")) is not None:
        return f"tcp-stream-{_first(tcp.get('tcp_tcp_stream'))}"
    if arp:
        return "lan-arp"
    if dns:
        qname = _first(dns.get("dns_dns_qry_name"), "")
        if qname:
            return f"dns-{qname}"
    if ip_src and ip_dst:
        endpoints = sorted([(ip_src, src_port), (ip_dst, dst_port)])
        proto = "tcp" if tcp else ("udp" if udp else ("icmp" if icmp else "ip"))
        return f"{proto}-{endpoints[0][0]}:{endpoints[0][1]}-{endpoints[1][0]}:{endpoints[1][1]}"
    return "lan-broadcast"


def _interpret_packet(
    *,
    lang: str,
    layers: dict[str, Any],
    protocols_raw: str,
    byte_len: int,
    who_from: str,
    who_to: str,
    ip_src: str,
    ip_dst: str,
    src_port: int,
    dst_port: int,
    src_mac: str,
    ctx: SessionContext,
) -> dict[str, Any]:
    arp = _get_layer(layers, "arp")
    dns = _get_layer(layers, "dns")
    mdns = _get_layer(layers, "mdns")
    tls = _get_layer(layers, "tls")
    http = _get_layer(layers, "http")
    dhcp = _get_layer(layers, "dhcp", "bootp")
    icmp = _get_layer(layers, "icmp", "icmpv6")
    tcp = _get_layer(layers, "tcp")
    udp = _get_layer(layers, "udp")
    quic = _get_layer(layers, "quic")

    # 1. ARP
    if arp:
        opcode = _to_int(arp.get("arp_arp_opcode"), 1)
        src_proto = _first(arp.get("arp_arp_src_proto_ipv4"), ip_src)
        dst_proto = _first(arp.get("arp_arp_dst_proto_ipv4"), ip_dst)
        if opcode == 1:
            return {
                "category": "lan",
                "protocol_badge": _tr(lang, "Local Device Search", "Tìm thiết bị cùng mạng"),
                "flow_title": _tr(lang, f"Finding {dst_proto} on Wi-Fi / VLAN", f"Tìm thiết bị {dst_proto} trong mạng"),
                "headline": _tr(lang, f"Asking the Wi-Fi: Who has address {dst_proto}?", f"Hỏi cả mạng Wi-Fi: Ai đang dùng địa chỉ {dst_proto}?"),
                "plain_summary": _tr(lang, f"{who_from} is asking every device on this Wi-Fi/VLAN who owns {dst_proto}.", f"{who_from} đang hỏi tất cả thiết bị cùng Wi-Fi/VLAN xem ai giữ địa chỉ {dst_proto}."),
                "what_happened": _tr(
                    lang,
                    f"Before sending data inside your local network, {who_from} needs the hardware card address of {dst_proto}. It shouts a quick question to everyone on the same Wi-Fi/VLAN.",
                    f"Để gửi dữ liệu trong mạng nội bộ, {who_from} cần biết mã phần cứng của thiết bị có địa chỉ {dst_proto} nên phát câu hỏi tới toàn mạng Wi-Fi/VLAN.",
                ),
                "analogy": _tr(lang, "Like walking into a room and calling out: 'Hey, who is Alex? Raise your hand so I can hand you this envelope!'", "Giống như bước vào phòng đông người và hỏi lớn: 'Ai là anh Minh giơ tay lên để tôi đưa thư tận tay!'"),
                "next_expected": _tr(lang, f"The device holding {dst_proto} will raise its hand and reply directly.", f"Thiết bị đang giữ {dst_proto} sẽ giơ tay trả lời lại."),
                "security": {"level": "info", "label": _tr(lang, "Local Wi-Fi / VLAN", "Mạng nội bộ Wi-Fi / VLAN"), "detail": _tr(lang, "Normal local device discovery.", "Hoạt động bình thường trong mạng cục bộ.")},
                "wireshark_equiv": f"ARP Who has {dst_proto}? Tell {src_proto}",
            }
        return {
            "category": "lan",
            "protocol_badge": _tr(lang, "Local Device Reply", "Thiết bị trả lời địa chỉ"),
            "flow_title": _tr(lang, f"Device {src_proto} confirmed", f"Xác nhận thiết bị {src_proto}"),
            "headline": _tr(lang, f"Reply: I am {src_proto}, send data to my hardware card!", f"Trả lời: Tôi là {src_proto}, hãy gửi tới tôi!"),
            "plain_summary": _tr(lang, f"{who_from} confirms it owns {src_proto} and shares its hardware address with {who_to}.", f"{who_from} xác nhận mình giữ {src_proto} và báo lại địa chỉ phần cứng cho {who_to}."),
            "what_happened": _tr(
                lang,
                f"{who_from} heard the local question and replied with its physical network card address ({src_mac}) so traffic can flow directly.",
                f"{who_from} đã nghe thấy câu hỏi tìm địa chỉ và phản hồi kèm mã card mạng ({src_mac}) để bắt đầu liên lạc trực tiếp.",
            ),
            "analogy": _tr(lang, "Like raising your hand and saying: 'That's me, I'm sitting right over here!'", "Giống như giơ tay lên đáp: 'Tôi đây, chỗ ngồi của tôi ở bàn này!'"),
            "next_expected": _tr(lang, "The asking device will now start sending actual messages.", "Máy hỏi sẽ bắt đầu gửi dữ liệu thực sự."),
            "security": {"level": "info", "label": _tr(lang, "Local Wi-Fi / VLAN", "Mạng nội bộ Wi-Fi / VLAN"), "detail": _tr(lang, "Normal local reply.", "Phản hồi tìm địa chỉ nội bộ bình thường.")},
            "wireshark_equiv": f"ARP {src_proto} is at {src_mac}",
        }

    # 2. DHCP
    if dhcp:
        msg_type = str(_first(dhcp.get("dhcp_dhcp_option_dhcp"), "") or _first(dhcp.get("bootp_bootp_option_dhcp"), ""))
        dhcp_map = {
            "1": (_tr(lang, "New device asking Router for a Wi-Fi address", "Thiết bị mới vào mạng đang xin địa chỉ IP"), _tr(lang, "A newly connected device is calling out for a Router to give it a network address.", "Thiết bị mới kết nối Wi-Fi đang tìm Router để xin cấp địa chỉ.")),
            "2": (_tr(lang, "Router offering a free network address", "Router mời nhận một địa chỉ mạng trống"), _tr(lang, "The Router offers an available IP address to the new device.", "Router đề nghị cấp cho thiết bị mới một địa chỉ còn trống.")),
            "3": (_tr(lang, "Device accepting the offered address", "Thiết bị đồng ý nhận địa chỉ được mời"), _tr(lang, "The device confirms it wants to use the offered address.", "Thiết bị xác nhận đồng ý sử dụng địa chỉ mạng này.")),
            "5": (_tr(lang, "Router finished setting up the device on Wi-Fi!", "Router chốt cấp địa chỉ thành công!"), _tr(lang, "Setup complete — the device now has a valid address to browse the Internet.", "Hoàn tất thủ tục — thiết bị đã sẵn sàng lên mạng!")),
        }
        title, desc = dhcp_map.get(msg_type, (_tr(lang, "Automatic Wi-Fi address setup", "Thủ tục xin cấp địa chỉ mạng tự động"), _tr(lang, "A device and the Router are setting up an automatic network address.", "Thiết bị và Router đang hoàn tất thủ tục cấp địa chỉ.")))
        return {
            "category": "lan",
            "protocol_badge": _tr(lang, "Wi-Fi Address Setup", "Cấp địa chỉ vào mạng"),
            "flow_title": _tr(lang, "Automatic Wi-Fi setup", "Thủ tục xin địa chỉ khi vào mạng"),
            "headline": title,
            "plain_summary": desc,
            "what_happened": _tr(
                lang,
                f"{desc} This automatic check-in lets phones and laptops join Wi-Fi without typing any technical numbers.",
                f"{desc} Thủ tục tự động này giúp điện thoại và máy tính vào Wi-Fi ngay mà không cần tự gõ thông số.",
            ),
            "analogy": _tr(lang, "Like checking into a hotel: the front desk hands you a room key and tells you where the elevator is.", "Giống như check-in khách sạn: lễ tân cấp số phòng tạm thời và chỉ đường lên thang máy."),
            "next_expected": _tr(lang, "Once configured, the device can look up websites and go online.", "Sau khi nhận đủ thông số, thiết bị bắt đầu truy cập Internet."),
            "security": {"level": "info", "label": _tr(lang, "Wi-Fi Setup", "Cấu hình mạng nội bộ"), "detail": _tr(lang, "Standard onboarding step.", "Thủ tục kết nối mạng bình thường.")},
            "wireshark_equiv": f"DHCP Message Type {msg_type or 'Transaction'}",
        }

    # 3. DNS / mDNS
    if dns or mdns:
        d = dns or mdns
        is_mdns = bool(mdns) or dst_port == 5353 or src_port == 5353
        is_resp = _to_bool(d.get("dns_dns_flags_response"))
        qname = _first(d.get("dns_dns_qry_name"), _tr(lang, "a website", "một trang web"))
        qtype_code = str(_first(d.get("dns_dns_qry_type"), "1"))
        qt_en, qt_vi = DNS_TYPES.get(qtype_code, (f"record #{qtype_code}", f"bản ghi mã {qtype_code}"))
        qtype_human = _tr(lang, qt_en, qt_vi)

        if not is_resp:
            badge = _tr(lang, "Find Smart Device on Wi-Fi", "Tìm thiết bị trong nhà") if is_mdns else _tr(lang, "Look Up Website Address", "Tìm địa chỉ trang web")
            return {
                "category": "dns" if not is_mdns else "lan",
                "protocol_badge": badge,
                "flow_title": _tr(lang, f"Looking up {qname}", f"Tìm đường đến {qname}"),
                "headline": _tr(lang, f"Asking for the address of '{qname}'", f"Hỏi đường đến trang '{qname}'"),
                "plain_summary": _tr(lang, f"{who_from} is asking {who_to} for the {qtype_human} of '{qname}'.", f"{who_from} đang hỏi {who_to} xem '{qname}' nằm ở {qtype_human} nào."),
                "what_happened": _tr(
                    lang,
                    f"Humans remember names like '{qname}', but the Internet routes traffic using numeric addresses. {who_from} asks the directory server to translate the name.",
                    f"Con người nhớ tên như '{qname}', nhưng mạng Internet lại định tuyến bằng dãy số. {who_from} gửi câu hỏi tra danh bạ để biết máy chủ nằm ở đâu.",
                ),
                "analogy": _tr(lang, "Like opening your Contacts app and searching a friend's name to get their phone number before calling.", "Giống như mở Danh bạ tìm tên bạn bè để lấy đúng số điện thoại trước khi bấm gọi."),
                "next_expected": _tr(lang, f"The directory server will send back the numeric address for '{qname}'.", f"Máy chủ danh bạ sẽ trả lại địa chỉ chính xác của '{qname}'."),
                "security": {
                    "level": "info",
                    "label": _tr(lang, "Public name lookup", "Hỏi tên miền công khai"),
                    "detail": _tr(lang, "Classic DNS queries are visible to the network provider.", "Tra cứu tên miền truyền thống không mã hóa tên trang web."),
                },
                "wireshark_equiv": f"DNS Standard query {qname}",
            }

        rcode = str(_first(d.get("dns_dns_flags_rcode"), "0"))
        (rc_en, rc_vi), sec_level = DNS_RCODES.get(rcode, ((f"Response code {rcode}", f"Mã phản hồi {rcode}"), "info"))
        rcode_label = _tr(lang, rc_en, rc_vi)
        ips = _as_list(d.get("dns_dns_a")) + _as_list(d.get("dns_dns_aaaa"))
        cnames = _as_list(d.get("dns_dns_cname"))
        dns_ms = _to_float(d.get("dns_dns_time"), 0.0) * 1000.0

        if rcode != "0":
            return {
                "category": "warning",
                "protocol_badge": _tr(lang, "Website Lookup Failed", "Không tìm thấy trang web"),
                "flow_title": _tr(lang, f"Failed lookup: {qname}", f"Tra cứu thất bại: {qname}"),
                "headline": _tr(lang, f"Could not find '{qname}': {rcode_label}", f"Không tìm được '{qname}': {rcode_label}"),
                "plain_summary": _tr(lang, f"The directory server reported an error for '{qname}': {rcode_label}.", f"Máy chủ danh bạ báo lỗi cho '{qname}': {rcode_label}."),
                "what_happened": _tr(
                    lang,
                    f"Looking up '{qname}' failed with '{rcode_label}'. This usually means a typo in the address, an expired site, or a network filter blocking it.",
                    f"Khi tìm địa chỉ cho '{qname}', máy chủ phản hồi '{rcode_label}'. Thường do gõ nhầm địa chỉ, trang web không tồn tại hoặc bị chặn.",
                ),
                "analogy": _tr(lang, "Like calling directory assistance and hearing: 'Sorry, that business is not listed.'", "Giống như tổng đài báo lại: 'Tên công ty bạn hỏi không có trong danh bạ.'"),
                "next_expected": _tr(lang, "Your browser may retry or show a 'Site can't be reached' page.", "Trình duyệt sẽ thử lại hoặc báo không tìm thấy trang."),
                "security": {"level": sec_level, "label": rcode_label, "detail": _tr(lang, "Name lookup failed.", "Tra cứu tên miền không thành công.")},
                "wireshark_equiv": f"DNS Standard query response ({rcode_label}) {qname}",
            }

        ans_parts = []
        if ips:
            ans_parts.append(", ".join(str(x) for x in ips[:3]))
        if cnames:
            ans_parts.append(_tr(lang, f"alias {', '.join(str(x) for x in cnames[:2])}", f"chuyển tiếp {', '.join(str(x) for x in cnames[:2])}"))
        ans_text = "; ".join(ans_parts) if ans_parts else _tr(lang, "address returned", "đã trả về địa chỉ")
        speed_note = _tr(lang, f" (took {dns_ms:.1f} ms)", f" (mất {dns_ms:.1f} ms)") if dns_ms > 0 else ""

        return {
            "category": "dns" if not is_mdns else "lan",
            "protocol_badge": _tr(lang, "Website Address Found", "Đã tìm thấy địa chỉ"),
            "flow_title": _tr(lang, f"Looking up {qname}", f"Tìm đường đến {qname}"),
            "headline": _tr(lang, f"Found address for '{qname}'{speed_note}", f"Đã biết địa chỉ của '{qname}'{speed_note}"),
            "plain_summary": _tr(lang, f"{who_from} replied that '{qname}' lives at {ans_text}.", f"{who_from} trả lời '{qname}' nằm ở địa chỉ {ans_text}."),
            "what_happened": _tr(
                lang,
                f"The directory server finished looking up '{qname}' and sent back the destination ({ans_text}). Your device can now connect directly.",
                f"Máy chủ danh bạ đã tra xong địa chỉ cho '{qname}' ({ans_text}) để máy của bạn kết nối trực tiếp ở bước sau.",
            ),
            "analogy": _tr(lang, "Directory assistance reads out the exact phone number so you can dial right away.", "Tổng đài đọc lại đúng số điện thoại để bạn bấm máy gọi ngay."),
            "next_expected": _tr(lang, f"Your device will knock on {qname}'s door to open a connection.", f"Máy bạn sẽ gõ cửa kết nối tới {qname}."),
            "security": {"level": "safe", "label": _tr(lang, "Lookup succeeded", "Tra cứu thành công"), "detail": _tr(lang, "Valid address returned.", "Đã nhận được địa chỉ hợp lệ.")},
            "wireshark_equiv": f"DNS Standard query response {qname} -> {', '.join(ips[:2])}",
        }

    # 4. TLS / HTTPS
    if tls or "tls" in protocols_raw or "ssl" in protocols_raw:
        sni = _first(tls.get("tls_tls_handshake_extensions_server_name"), "")
        hs_type = str(_first(tls.get("tls_tls_handshake_type"), ""))
        content_types = _as_list(tls.get("tls_tls_record_content_type"))

        if hs_type == "1" or sni:
            target_name = sni or who_to
            return {
                "category": "web_secure",
                "protocol_badge": _tr(lang, "Setting Up Security Lock", "Tạo khóa bảo mật"),
                "flow_title": _tr(lang, f"Visit {target_name}", f"Truy cập bảo mật {target_name}"),
                "headline": _tr(lang, f"Asking {target_name} to lock & encrypt the connection", f"Xin tạo ổ khóa mã hóa bảo mật với {target_name}"),
                "plain_summary": _tr(lang, f"{who_from} greets {target_name} and shares which encryption methods it supports.", f"{who_from} chào {target_name} và gửi danh sách các cách mã hóa an toàn."),
                "what_happened": _tr(
                    lang,
                    f"Before sending any private pages or passwords, {who_from} tells {target_name} which encryption locks it supports so nobody on the Wi-Fi can eavesdrop.",
                    f"Trước khi gửi nội dung riêng tư, {who_from} đề xuất các cách mã hóa mạnh nhất cho {target_name} để không ai trên mạng đọc trộm được.",
                ),
                "analogy": _tr(lang, "Like two people agreeing on a secret code language before talking in a crowded cafe.", "Giống như hai người thống nhất mật mã riêng trước khi nói chuyện bí mật ở quán đông người."),
                "next_expected": _tr(lang, "The website will prove its identity with a digital certificate and pick the lock.", "Trang web sẽ xuất trình chứng chỉ xác thực danh tính và chốt khóa mã hóa."),
                "security": {"level": "safe", "label": _tr(lang, "Encryption starting", "Đang bật khóa bảo mật"), "detail": _tr(lang, f"Protecting session with {target_name}.", f"Bảo vệ phiên kết nối với {target_name}.")},
                "wireshark_equiv": f"TLS Client Hello (SNI={sni or 'N/A'})",
            }
        if hs_type == "2":
            return {
                "category": "web_secure",
                "protocol_badge": _tr(lang, "Security Lock Verified", "Xác nhận trang web thật"),
                "flow_title": _tr(lang, f"Securing connection with {who_from}", f"Chốt khóa bảo mật với {who_from}"),
                "headline": _tr(lang, "Website proved its identity and locked the channel", "Máy chủ chứng minh trang thật và chốt khóa bảo mật"),
                "plain_summary": _tr(lang, f"{who_from} selected the encryption method and verified its identity.", f"{who_from} đã chọn xong cách mã hóa và xác thực danh tính."),
                "what_happened": _tr(
                    lang,
                    "The server confirmed the security lock to use for this entire visit so passwords, chats, and pages stay scrambled against eavesdroppers.",
                    "Máy chủ xác nhận phương thức mã hóa cho toàn bộ phiên truy cập để bảo vệ mật khẩu và nội dung cá nhân.",
                ),
                "analogy": _tr(lang, "Showing an official ID badge and clicking the padlock shut.", "Xuất trình thẻ căn cước có dấu xác thực rồi bấm khóa cửa an toàn."),
                "next_expected": _tr(lang, "Encrypted website content will now start flowing.", "Hai bên bắt đầu truyền dữ liệu trang web đã mã hóa."),
                "security": {"level": "safe", "label": _tr(lang, "Verified & Encrypted", "Đã xác thực & bảo mật"), "detail": _tr(lang, "Identity and encryption confirmed.", "Chứng chỉ bảo mật hợp lệ.")},
                "wireshark_equiv": "TLS Server Hello / Certificate",
            }
        if "23" in [str(c) for c in content_types] or tls.get("tls_tls_app_data") is not None:
            return {
                "category": "web_secure",
                "protocol_badge": _tr(lang, "Encrypted Web Data", "Dữ liệu web đã khóa"),
                "flow_title": _tr(lang, f"Encrypted session ({who_to if who_from in ('My Device', 'Máy của bạn') else who_from})", f"Truyền dữ liệu bảo mật ({who_to if who_from in ('My Device', 'Máy của bạn') else who_from})"),
                "headline": _tr(lang, "Sending or loading locked, private web content", "Đang tải hoặc gửi dữ liệu đã được khóa bảo mật"),
                "plain_summary": _tr(lang, f"{who_from} is sending scrambled, private data to {who_to}.", f"{who_from} đang gửi gói dữ liệu đã khóa an toàn tới {who_to}."),
                "what_happened": _tr(
                    lang,
                    "This packet carries real website or app content inside an encrypted tunnel. Even packet sniffers on the same Wi-Fi only see scrambled noise.",
                    "Gói tin này chứa nội dung web/ứng dụng thật nằm bên trong lớp khóa bảo mật. Kể cả người khác cùng Wi-Fi bắt được gói cũng chỉ thấy dữ liệu xáo trộn.",
                ),
                "analogy": _tr(lang, "A sealed armored envelope: onlookers see who is mailing whom, but cannot read a single word inside.", "Như phong bì niêm phong kín: người ngoài thấy gửi từ đâu đến đâu nhưng không thể đọc nội dung bên trong."),
                "next_expected": _tr(lang, "The other side confirms receipt and sends the next piece of content.", "Bên nhận xác nhận đã nhận và gửi tiếp phần nội dung tiếp theo."),
                "security": {"level": "safe", "label": _tr(lang, "Encrypted & Safe", "Đã mã hóa an toàn"), "detail": _tr(lang, "Protected against Wi-Fi snooping.", "An toàn trước hành vi nghe lén.")},
                "wireshark_equiv": f"TLS Application Data (len={byte_len})",
            }
        return {
            "category": "web_secure",
            "protocol_badge": _tr(lang, "Security Handshake", "Thủ tục bảo mật"),
            "flow_title": _tr(lang, "Security key setup", "Thiết lập khóa bảo mật"),
            "headline": _tr(lang, "Finishing the security lock setup", "Đang hoàn tất khóa bảo mật trước khi truyền tin"),
            "plain_summary": _tr(lang, f"{who_from} and {who_to} are finalizing their encryption keys.", f"{who_from} và {who_to} đang hoàn tất khóa phiên bảo mật."),
            "what_happened": _tr(lang, "Final handshake step switching the connection into fully encrypted mode.", "Bước cuối cùng để chuyển toàn bộ kết nối sang chế độ mã hóa."),
            "analogy": _tr(lang, "Testing the lock key one last time before sending valuables.", "Thử lại ổ khóa lần cuối trước khi gửi đồ quan trọng."),
            "next_expected": _tr(lang, "Encrypted app data begins immediately after.", "Ngay sau đó dữ liệu được truyền đi an toàn."),
            "security": {"level": "safe", "label": _tr(lang, "Encrypted channel", "Kênh bảo mật"), "detail": _tr(lang, "Finalizing encryption.", "Đang hoàn tất mã hóa.")},
            "wireshark_equiv": "TLS Handshake / Change Cipher Spec",
        }

    # 5. HTTP (Unencrypted)
    if http or ((src_port == 80 or dst_port == 80) and tcp and _to_int(tcp.get("tcp_tcp_len"), 0) > 0):
        method = _first(http.get("http_http_request_method"), "")
        uri = _first(http.get("http_http_request_uri"), "")
        host = _first(http.get("http_http_host"), "")
        status_code = _first(http.get("http_http_response_code"), "")
        if method:
            return {
                "category": "web_plain",
                "protocol_badge": _tr(lang, "Unencrypted Web Warning!", "Cảnh báo: Web không mã hóa!"),
                "flow_title": _tr(lang, f"Unencrypted visit to {host or who_to}", f"Truy cập trần tới {host or who_to}"),
                "headline": _tr(lang, f"Warning: Sending {method} request to {host}{uri} WITHOUT a lock!", f"Cảnh báo: Gửi yêu cầu tới {host}{uri} KHÔNG có khóa bảo mật!"),
                "plain_summary": _tr(lang, f"{who_from} sent a readable plain-text request to {host or who_to}{uri}.", f"{who_from} vừa gửi thông tin dạng chữ trần đọc được trực tiếp tới {host or who_to}{uri}."),
                "what_happened": _tr(
                    lang,
                    f"This connection uses plain HTTP instead of HTTPS. Everything inside—such as '{uri}' or any form passwords—travels in plain text across the Wi-Fi.",
                    f"Kết nối này dùng web thường không có ổ khóa bảo mật. Mọi nội dung gửi đi—kể cả đường dẫn '{uri}' hay mật khẩu nếu có—đều lộ rõ trên đường truyền.",
                ),
                "analogy": _tr(lang, "Like writing a message on a postcard with no envelope: anyone who handles it along the way can read it.", "Giống như viết chữ lên tấm bưu thiếp không bỏ phong bì: ai cầm qua tay cũng đọc được hết."),
                "next_expected": _tr(lang, "The server will reply in plain text or redirect to a secure HTTPS page.", "Máy chủ sẽ trả lời hoặc chuyển hướng sang trang bảo mật."),
                "security": {"level": "warn", "label": _tr(lang, "Not Encrypted — Risky on public Wi-Fi", "Không mã hóa — Dễ bị nghe lén"), "detail": _tr(lang, "Anyone on the same Wi-Fi could read this.", "Người khác cùng mạng có thể đọc được.")},
                "wireshark_equiv": f"HTTP {method} {uri}",
            }
        if status_code:
            return {
                "category": "web_plain",
                "protocol_badge": _tr(lang, "Unencrypted Web Reply", "Phản hồi web không khóa"),
                "flow_title": _tr(lang, f"Unencrypted reply from {who_from}", f"Phản hồi không mã hóa từ {who_from}"),
                "headline": _tr(lang, f"Server replied with status {status_code} (Unencrypted)", f"Máy chủ trả lời mã {status_code} (không có khóa bảo mật)"),
                "plain_summary": _tr(lang, f"{who_from} sent an unencrypted web response ({status_code}) to {who_to}.", f"{who_from} trả về kết quả web không mã hóa ({status_code}) cho {who_to}."),
                "what_happened": _tr(lang, f"The server responded with status code {status_code} (200 means OK, 301/302 means redirect, 404 means not found) without encryption.", f"Máy chủ phản hồi mã trạng thái {status_code} (200 là thành công, 404 là không thấy trang) mà không có lớp mã hóa."),
                "analogy": _tr(lang, "An open reply postcard sent back to your mailbox.", "Một tấm bưu thiếp trả lời gửi ngược lại cho bạn."),
                "next_expected": _tr(lang, "Your browser displays the page or redirects.", "Trình duyệt hiển thị nội dung hoặc chuyển trang."),
                "security": {"level": "warn", "label": _tr(lang, "Not Encrypted", "Không mã hóa"), "detail": _tr(lang, "Reply sent without encryption.", "Nội dung trả về không được mã hóa.")},
                "wireshark_equiv": f"HTTP/1.1 {status_code}",
            }

    # 6. QUIC / HTTP3
    if quic or "quic" in protocols_raw or (udp and (src_port == 443 or dst_port == 443)):
        return {
            "category": "web_secure",
            "protocol_badge": _tr(lang, "High-Speed Secure Web", "Web siêu tốc có bảo mật"),
            "flow_title": _tr(lang, f"Fast secure stream with {who_to if who_from in ('My Device', 'Máy của bạn') else who_from}", f"Kết nối tốc độ cao với {who_to if who_from in ('My Device', 'Máy của bạn') else who_from}"),
            "headline": _tr(lang, "Loading web or video over fast encrypted highway", "Đang tải web hoặc video tốc độ cao có khóa bảo mật"),
            "plain_summary": _tr(lang, f"{who_from} is exchanging encrypted fast-lane web data with {who_to}.", f"{who_from} đang truyền dữ liệu web thế hệ mới đã mã hóa với {who_to}."),
            "what_happened": _tr(
                lang,
                "Modern browsers and services (YouTube, Google, Facebook) use this newer encrypted fast-lane protocol so pages and videos start faster with built-in privacy.",
                "Trình duyệt và các dịch vụ lớn (YouTube, Google, Facebook) dùng giao thức hiện đại này để tải trang và video nhanh hơn mà vẫn mặc định mã hóa toàn bộ.",
            ),
            "analogy": _tr(lang, "Like driving on a private express toll lane with tinted bulletproof glass: faster and completely private.", "Giống như đi trên làn đường cao tốc riêng có kính chống nhìn trộm: vừa nhanh vừa kín đáo."),
            "next_expected": _tr(lang, "Encrypted video/page packets continue streaming smoothly.", "Các gói dữ liệu tiếp tục chảy mượt mà."),
            "security": {"level": "safe", "label": _tr(lang, "Encrypted Fast Lane", "Đã mã hóa tốc độ cao"), "detail": _tr(lang, "Modern HTTP/3 encryption enabled.", "Mặc định bảo mật cao.")},
            "wireshark_equiv": f"QUIC Protected Payload (UDP {src_port} -> {dst_port})",
        }

    # 7. ICMP / Ping
    if icmp:
        icmp_type = _to_int(icmp.get("icmp_icmp_type") or icmp.get("icmpv6_icmpv6_type"), -1)
        if icmp_type in (8, 128):
            return {
                "category": "control",
                "protocol_badge": _tr(lang, "Connection Check", "Kiểm tra kết nối"),
                "flow_title": _tr(lang, f"Checking if {who_to} is online", f"Kiểm tra đường truyền tới {who_to}"),
                "headline": _tr(lang, f"Checking connection: 'Hey {who_to}, are you reachable?'", f"Gửi tín hiệu hỏi thăm: '{who_to} còn hoạt động không?'"),
                "plain_summary": _tr(lang, f"{who_from} sent a quick Ping check to see if {who_to} responds.", f"{who_from} gửi tín hiệu kiểm tra xem {who_to} có thông mạng không."),
                "what_happened": _tr(lang, "Your device sent a tiny echo test signal to check if the destination is online and measure how fast the round trip is.", "Máy tính gửi một tín hiệu thử nhỏ để đo xem máy đích có bật và mất bao lâu để phản hồi."),
                "analogy": _tr(lang, "Like shouting 'Hello!' across a valley to hear if an echo comes back.", "Giống như hét 'Alo!' vào hang núi để xem có tiếng vọng lại ngay không."),
                "next_expected": _tr(lang, "If reachable, the destination replies immediately.", "Nếu đường truyền thông suốt, máy đích sẽ trả lời ngay."),
                "security": {"level": "info", "label": _tr(lang, "Health check", "Tín hiệu kiểm tra"), "detail": _tr(lang, "Routine connectivity test.", "Kiểm tra kết nối cơ bản.")},
                "wireshark_equiv": "ICMP Echo (ping) request",
            }
        if icmp_type in (0, 129):
            return {
                "category": "control",
                "protocol_badge": _tr(lang, "Connection Alive", "Đường truyền thông suốt"),
                "flow_title": _tr(lang, f"Checking if {who_from} is online", f"Kiểm tra đường truyền tới {who_from}"),
                "headline": _tr(lang, "Reply received: 'Yes, I am online and reachable!'", "Đã có phản hồi: 'Tôi vẫn đang hoạt động tốt!'"),
                "plain_summary": _tr(lang, f"{who_from} answered the Ping test from {who_to}.", f"{who_from} đã trả lời tín hiệu kiểm tra cho {who_to}."),
                "what_happened": _tr(lang, "Receiving this reply proves the network path between both devices is open and working.", "Nhận được phản hồi này chứng tỏ đường truyền giữa hai thiết bị hoàn toàn thông suốt."),
                "analogy": _tr(lang, "The clear echo 'Hello!' coming right back to you.", "Tiếng vọng 'Alo!' quay trở lại rõ ràng."),
                "next_expected": _tr(lang, "The test tool calculates the round-trip response time.", "Công cụ kiểm tra ghi nhận thời gian phản hồi."),
                "security": {"level": "safe", "label": _tr(lang, "Path healthy", "Đường truyền tốt"), "detail": _tr(lang, "Destination responded normally.", "Máy đích phản hồi bình thường.")},
                "wireshark_equiv": "ICMP Echo (ping) reply",
            }
        if icmp_type == 3:
            return {
                "category": "warning",
                "protocol_badge": _tr(lang, "Delivery Failed", "Không gửi tới đích được"),
                "flow_title": _tr(lang, f"Unreachable: {who_to}", f"Không thể tới {who_to}"),
                "headline": _tr(lang, "Error notice: Could not reach that destination", "Báo lỗi: Đường đi tới máy hoặc dịch vụ đích bị chặn"),
                "plain_summary": _tr(lang, f"{who_from} reported that an earlier packet could not be delivered.", f"{who_from} báo rằng gói tin trước đó không tới được nơi nhận."),
                "what_happened": _tr(lang, "A router or firewall reported that the destination address or service port cannot be reached.", "Router hoặc tường lửa báo không tới được đích hoặc cổng dịch vụ đang đóng."),
                "analogy": _tr(lang, "The mail carrier returning a letter stamped 'Address unreachable or gate locked'.", "Người đưa thư quay lại báo: 'Địa chỉ này không có người nhận hoặc cổng khóa.'"),
                "next_expected": _tr(lang, "The app may retry or report a connection error.", "Ứng dụng có thể thử lại hoặc báo lỗi mạng."),
                "security": {"level": "warn", "label": _tr(lang, "Unreachable", "Không tới được đích"), "detail": _tr(lang, "Check destination or firewall.", "Kiểm tra lại địa chỉ hoặc tường lửa.")},
                "wireshark_equiv": "ICMP Destination Unreachable",
            }
        return {
            "category": "control",
            "protocol_badge": _tr(lang, "Network Notice", "Thông báo mạng"),
            "flow_title": _tr(lang, f"Network notice ({who_from} ↔ {who_to})", f"Thông báo mạng ({who_from} ↔ {who_to})"),
            "headline": _tr(lang, "Automated network status notice", "Thông báo trạng thái đường truyền tự động"),
            "plain_summary": _tr(lang, f"{who_from} sent a network status message to {who_to}.", f"{who_from} gửi thông báo kỹ thuật về tình trạng mạng cho {who_to}."),
            "what_happened": _tr(lang, "Devices use control messages to report routing status or discover neighbors automatically.", "Các thiết bị dùng thông báo này để tự phối hợp đường đi trên mạng."),
            "analogy": _tr(lang, "Automated road signs updating drivers about traffic conditions.", "Biển báo giao thông tự động thông báo tình trạng đường xá."),
            "next_expected": _tr(lang, "Devices adjust automatically.", "Hệ thống tự điều chỉnh theo thông báo."),
            "security": {"level": "info", "label": _tr(lang, "System signal", "Tín hiệu hệ thống"), "detail": _tr(lang, "Routine network coordination.", "Hoạt động điều phối mạng bình thường.")},
            "wireshark_equiv": f"ICMP Type {icmp_type}",
        }

    # 8. TCP
    if tcp:
        syn = _to_bool(tcp.get("tcp_tcp_flags_syn"))
        ack = _to_bool(tcp.get("tcp_tcp_flags_ack"))
        fin = _to_bool(tcp.get("tcp_tcp_flags_fin"))
        rst = _to_bool(tcp.get("tcp_tcp_flags_reset"))
        psh = _to_bool(tcp.get("tcp_tcp_flags_push"))
        tcp_len = _to_int(tcp.get("tcp_tcp_len"), 0)
        is_retrans = any(k in tcp for k in ("tcp_tcp_analysis_retransmission", "tcp_tcp_analysis_fast_retransmission", "tcp_tcp_analysis_spurious_retransmission"))
        is_dup_ack = "tcp_tcp_analysis_duplicate_ack" in tcp
        svc_name, _ = _port_meaning(dst_port if dst_port < src_port or dst_port in WELL_KNOWN_PORTS else src_port, lang)

        if is_retrans:
            return {
                "category": "warning",
                "protocol_badge": _tr(lang, "Packet Lost — Resending", "Mạng yếu — Đang gửi lại"),
                "flow_title": _tr(lang, f"Slow / dropped packet with {who_to}", f"Sự cố rớt gói với {who_to}"),
                "headline": _tr(lang, "Warning: Had to resend a packet that got lost on the network!", "Cảnh báo: Phải gửi lại gói tin vì đường truyền bị rớt!"),
                "plain_summary": _tr(lang, f"{who_from} re-sent data to {who_to} because the earlier copy never got confirmed.", f"{who_from} phải gửi lại gói tin tới {who_to} do gói trước nghi bị thất lạc."),
                "what_happened": _tr(lang, "When no confirmation comes back in time, your device automatically resends the missing piece. Seeing many of these means weak Wi-Fi or congestion.", "Khi chờ lâu không thấy bên kia xác nhận, máy tự gửi lại gói cũ. Thấy nhiều gói này là dấu hiệu Wi-Fi yếu hoặc mạng nghẽn."),
                "analogy": _tr(lang, "Like texting someone again because your previous message never showed 'Delivered'.", "Giống như nhắn tin lại lần nữa vì mãi không thấy người kia báo 'Đã nhận'."),
                "next_expected": _tr(lang, "The receiver will confirm once this retry arrives.", "Bên nhận sẽ xác nhận lại khi nhận được bản gửi lại."),
                "security": {"level": "warn", "label": _tr(lang, "Packet loss / Lag sign", "Dấu hiệu rớt gói / mạng chậm"), "detail": _tr(lang, "Indicates Wi-Fi interference or congestion.", "Đường truyền có dấu hiệu nghẽn hoặc mất gói.")},
                "wireshark_equiv": f"TCP Retransmission {src_port} -> {dst_port}",
            }
        if rst:
            return {
                "category": "warning",
                "protocol_badge": _tr(lang, "Connection Cut Off", "Ngắt kết nối đột ngột"),
                "flow_title": _tr(lang, f"Rejected / reset ({who_from} ↔ {who_to})", f"Kết nối bị từ chối ({who_from} ↔ {who_to})"),
                "headline": _tr(lang, "Connection was rejected or hung up abruptly!", "Kết nối bị từ chối hoặc ngắt ngang đột ngột!"),
                "plain_summary": _tr(lang, f"{who_from} abruptly terminated the connection with {who_to}.", f"{who_from} gửi tín hiệu ngắt thẳng thừng kết nối với {who_to}."),
                "what_happened": _tr(lang, "Instead of saying goodbye politely, one side closed the door immediately — common when a service port is closed, blocked by a firewall, or an app crashed.", "Thay vì chào tạm biệt lịch sự, một bên đóng sập cửa ngay lập tức — thường do cổng đang đóng, tường lửa chặn hoặc ứng dụng tắt ngang."),
                "analogy": _tr(lang, "Like hanging up a phone call abruptly or knocking on a locked door.", "Giống như bấm cúp máy cái rụp giữa chừng hoặc gõ nhầm cửa khóa trái."),
                "next_expected": _tr(lang, "This connection is canceled immediately.", "Kết nối này chấm dứt hoàn toàn ngay lập tức."),
                "security": {"level": "warn", "label": _tr(lang, "Rejected / Aborted", "Từ chối / Ngắt ngang"), "detail": _tr(lang, "Closed port, firewall block, or abrupt app exit.", "Cổng đóng, tường lửa chặn hoặc tắt đột ngột.")},
                "wireshark_equiv": f"TCP [RST] {src_port} -> {dst_port}",
            }
        if syn and not ack:
            return {
                "category": "handshake",
                "protocol_badge": _tr(lang, "Opening Connection (1/3)", "Xin mở kết nối (1/3)"),
                "flow_title": _tr(lang, f"Connect to {who_to}", f"Mở kết nối tới {who_to}"),
                "headline": _tr(lang, f"Step 1/3: Knocking on {who_to}'s door to connect", f"Bước 1/3: Gõ cửa xin kết nối tới {who_to}"),
                "plain_summary": _tr(lang, f"{who_from} is asking {who_to} to open a reliable connection for {svc_name}.", f"{who_from} đang gõ cửa {who_to} để xin mở kênh liên lạc ổn định ({svc_name})."),
                "what_happened": _tr(lang, f"Before exchanging real data, {who_from} sends a polite greeting to check whether {who_to} is ready to talk.", f"Trước khi gửi dữ liệu thật, {who_from} luôn chào hỏi để kiểm tra xem {who_to} có sẵn sàng nhận kết nối không."),
                "analogy": _tr(lang, "Starting a phone call: 'Hello, can you hear me clearly?'", "Bắt đầu cuộc gọi: 'Alo, bạn có nghe rõ tôi nói không?'"),
                "next_expected": _tr(lang, f"{who_to} will reply in Step 2/3 to accept the connection.", f"{who_to} sẽ trả lời ở Bước 2/3 để đồng ý mở cửa."),
                "security": {"level": "info", "label": _tr(lang, "Starting connection", "Khởi tạo kết nối"), "detail": _tr(lang, "Step 1 of 3-way connection handshake.", "Bước đầu tiên của bắt tay kết nối.")},
                "wireshark_equiv": f"TCP {src_port} -> {dst_port} [SYN]",
            }
        if syn and ack:
            return {
                "category": "handshake",
                "protocol_badge": _tr(lang, "Connection Accepted (2/3)", "Đồng ý kết nối (2/3)"),
                "flow_title": _tr(lang, f"Accepted by {who_from}", f"Chấp nhận kết nối từ {who_to}"),
                "headline": _tr(lang, "Step 2/3: Server opened the door and greeted back!", "Bước 2/3: Máy chủ đồng ý mở cửa và chào lại!"),
                "plain_summary": _tr(lang, f"{who_from} accepted the connection request from {who_to}.", f"{who_from} đồng ý nhận kết nối từ {who_to} và báo đã nghe rõ."),
                "what_happened": _tr(lang, "The server confirms it received your knock and is ready to receive data.", "Máy chủ xác nhận đã nghe thấy lời mời ở bước 1 và sẵn sàng trao đổi dữ liệu."),
                "analogy": _tr(lang, "The person on the other end answers: 'Yes, I hear you! Can you hear me?'", "Đầu dây bên kia đáp lại: 'Nghe rõ lắm! Bạn nghe rõ tôi chứ?'"),
                "next_expected": _tr(lang, f"{who_to} sends one tiny confirmation (Step 3/3) and the line is open.", f"{who_to} xác nhận lại một cái (Bước 3/3) là hai bên chính thức thông tuyến."),
                "security": {"level": "safe", "label": _tr(lang, "Server ready", "Máy chủ sẵn sàng"), "detail": _tr(lang, "Service is open and responsive.", "Dịch vụ đang mở và phản hồi tốt.")},
                "wireshark_equiv": f"TCP {src_port} -> {dst_port} [SYN, ACK]",
            }
        if fin:
            return {
                "category": "handshake",
                "protocol_badge": _tr(lang, "Closing Connection", "Đóng kết nối êm đẹp"),
                "flow_title": _tr(lang, f"Session ended ({who_from} ↔ {who_to})", f"Kết thúc phiên ({who_from} ↔ {who_to})"),
                "headline": _tr(lang, "Saying goodbye and closing the connection cleanly", "Chào tạm biệt để đóng kết nối một cách gọn gàng"),
                "plain_summary": _tr(lang, f"{who_from} finished sending data and asked to close the session.", f"{who_from} báo đã truyền xong dữ liệu và muốn đóng kết nối."),
                "what_happened": _tr(lang, "Once a web page finishes loading, both sides politely close the channel to free up memory.", "Khi đã tải xong trang web hoặc hoàn tất việc, bên gửi chủ động đóng kênh để giải phóng tài nguyên."),
                "analogy": _tr(lang, "Ending a phone call politely: 'All done, talk to you later, bye!'", "Kết thúc cuộc gọi lịch sự: 'Tôi nói xong rồi nhé, tạm biệt!'"),
                "next_expected": _tr(lang, "The other side confirms goodbye and closes its end too.", "Bên kia xác nhận và cũng đóng chiều còn lại."),
                "security": {"level": "info", "label": _tr(lang, "Clean close", "Đóng kết nối chuẩn"), "detail": _tr(lang, "Normal end of session.", "Phiên làm việc kết thúc bình thường.")},
                "wireshark_equiv": f"TCP {src_port} -> {dst_port} [FIN, ACK]",
            }
        if is_dup_ack:
            return {
                "category": "warning",
                "protocol_badge": _tr(lang, "Missing Piece Notice", "Báo thiếu một gói tin"),
                "flow_title": _tr(lang, f"Recovering missing piece with {who_to}", f"Kiểm tra thiếu gói với {who_to}"),
                "headline": _tr(lang, "Heads up: Still waiting for an earlier missing packet!", "Nhắc nhẹ: Tôi vẫn đang chờ một gói ở giữa bị trễ!"),
                "plain_summary": _tr(lang, f"{who_from} sent a repeat receipt because a packet in between has not arrived.", f"{who_from} gửi xác nhận lặp lại để báo có gói tin ở giữa chưa tới."),
                "what_happened": _tr(lang, "Later packets arrived out of order while an earlier chunk is still missing, so the receiver reminds the sender.", "Gói sau đã tới nhưng gói trước bị trễ, máy nhận liền nhắc bên gửi kiểm tra."),
                "analogy": _tr(lang, "Like noticing page 5 is missing when page 6 arrives, and saying: 'I still only have up to page 4!'", "Giống như nhận được trang 6 nhưng thiếu trang 5, liền nhắn: 'Tôi mới có đến trang 4 thôi!'"),
                "next_expected": _tr(lang, "After 3 reminders, the sender immediately resends the missing piece.", "Nếu nhắc 3 lần, bên gửi sẽ gửi bù ngay gói bị thiếu."),
                "security": {"level": "warn", "label": _tr(lang, "Out-of-order / loss", "Lệch thứ tự / rớt gói"), "detail": _tr(lang, "Self-healing packet recovery.", "Cơ chế tự sửa lỗi thiếu gói.")},
                "wireshark_equiv": f"TCP Dup ACK {src_port} -> {dst_port}",
            }
        if tcp_len > 0 or psh:
            is_secure_port = dst_port in (443, 465, 853, 993, 8443) or src_port in (443, 465, 853, 993, 8443)
            return {
                "category": "web_secure" if is_secure_port else "other",
                "protocol_badge": _tr(lang, "Sending Data", "Đang truyền dữ liệu"),
                "flow_title": _tr(lang, f"Data exchange ({svc_name})", f"Trao đổi dữ liệu ({svc_name})"),
                "headline": _tr(lang, f"Carrying real app data ({svc_name})", f"Đang gửi/nhận dữ liệu thực tế ({svc_name})"),
                "plain_summary": _tr(lang, f"{who_from} delivered {tcp_len} bytes of data to {who_to}.", f"{who_from} gửi {tcp_len} byte dữ liệu tới {who_to}."),
                "what_happened": _tr(lang, f"The connection is open and this packet is actively carrying {tcp_len} bytes of content for {svc_name}.", f"Đường truyền đã thông và gói này đang chở {tcp_len} byte nội dung cho {svc_name}."),
                "analogy": _tr(lang, "A delivery truck carrying cargo along an already-cleared highway.", "Xe tải đang chở hàng chạy trên tuyến đường đã thông xe."),
                "next_expected": _tr(lang, "The receiver confirms delivery or replies with more data.", "Bên nhận xác nhận đã nhận hoặc gửi dữ liệu phản hồi."),
                "security": {"level": "safe" if is_secure_port else "info", "label": _tr(lang, "Protected channel" if is_secure_port else "Normal data transfer", "Kênh bảo mật" if is_secure_port else "Truyền dữ liệu bình thường"), "detail": _tr(lang, "Active data transfer.", "Trao đổi dữ liệu đang diễn ra.")},
                "wireshark_equiv": f"TCP {src_port} -> {dst_port} [{'PSH, ' if psh else ''}ACK] Len={tcp_len}",
            }
        return {
            "category": "control",
            "protocol_badge": _tr(lang, "Receipt Confirmed", "Xác nhận đã nhận"),
            "flow_title": _tr(lang, f"Connection {svc_name}", f"Kết nối {svc_name}"),
            "headline": _tr(lang, "Quick receipt: 'Got your previous message, go ahead!'", "Gói báo nhận: 'Đã nhận đủ phần trước, mời gửi tiếp!'"),
            "plain_summary": _tr(lang, f"{who_from} confirmed receipt to {who_to} (or completed connection Step 3/3).", f"{who_from} báo cho {who_to} biết đã nhận đủ dữ liệu trước đó."),
            "what_happened": _tr(lang, "A tiny receipt packet with no extra content, used to confirm earlier data arrived safely.", "Gói tin nhỏ không chở dữ liệu, chỉ đóng vai trò ký biên nhận để đảm bảo không sót gói."),
            "analogy": _tr(lang, "Like replying 'Got it!' to a friend's text.", "Giống như nhắn gọn một chữ 'Đã nhận!'."),
            "next_expected": _tr(lang, "The sender keeps streaming the next chunks.", "Bên gửi yên tâm gửi tiếp phần sau."),
            "security": {"level": "info", "label": _tr(lang, "Delivery receipt", "Ký nhận gói tin"), "detail": _tr(lang, "Keeps transfer reliable.", "Đảm bảo truyền tin đủ không thiếu.")},
            "wireshark_equiv": f"TCP {src_port} -> {dst_port} [ACK]",
        }

    # 9. UDP
    if udp:
        svc_name, svc_desc = _port_meaning(dst_port if dst_port in WELL_KNOWN_PORTS else src_port, lang)
        is_lan = dst_port in (1900, 5353, 5355, 137, 138) or ip_dst.startswith(("224.", "239.", "ff02::"))
        return {
            "category": "lan" if is_lan else "other",
            "protocol_badge": _tr(lang, "Local Discovery" if is_lan else "Fast Message", "Tìm thiết bị LAN" if is_lan else "Gửi nhanh"),
            "flow_title": svc_name,
            "headline": _tr(lang, f"Fast message without waiting: {svc_name}", f"Gửi tin nhanh không cần bắt tay: {svc_name}"),
            "plain_summary": _tr(lang, f"{who_from} sent a fast message to {who_to} ({svc_name}).", f"{who_from} gửi gói tin nhanh tới {who_to} ({svc_name})."),
            "what_happened": f"{svc_desc} " + _tr(lang, "Sent immediately without spending time on a 3-step handshake.", "Gửi thẳng đi ngay mà không tốn thời gian làm thủ tục bắt tay."),
            "analogy": _tr(lang, "Dropping an express postcard straight into a mailbox without waiting for a signature.", "Gửi chuyển phát nhanh bỏ thẳng vào hòm thư mà không chờ ký nhận."),
            "next_expected": _tr(lang, "The receiver handles it right away if it arrives.", "Thiết bị nhận xử lý ngay khi nhận được."),
            "security": {"level": "info", "label": _tr(lang, "Fast transfer", "Truyền nhanh"), "detail": _tr(lang, "Prioritizes speed or local discovery.", "Ưu tiên tốc độ hoặc dò tìm nội bộ.")},
            "wireshark_equiv": f"UDP {src_port} -> {dst_port} Len={byte_len}",
        }

    return {
        "category": "other",
        "protocol_badge": protocols_raw.split(":")[-1].upper() if protocols_raw else _tr(lang, "Network Packet", "Gói mạng"),
        "flow_title": _tr(lang, f"Activity between {who_from} and {who_to}", f"Trao đổi giữa {who_from} và {who_to}"),
        "headline": _tr(lang, f"Network activity from {who_from} to {who_to}", f"Hoạt động mạng từ {who_from} tới {who_to}"),
        "plain_summary": _tr(lang, f"{who_from} sent a {byte_len}-byte packet to {who_to}.", f"{who_from} gửi một gói tin dài {byte_len} byte tới {who_to}."),
        "what_happened": _tr(lang, "Network traffic moving between devices.", "Dữ liệu đang di chuyển giữa hai thiết bị trên mạng."),
        "analogy": _tr(lang, "A standard parcel moving through the postal network.", "Một bưu kiện đang di chuyển qua hệ thống bưu chính."),
        "next_expected": _tr(lang, "The receiving device processes the header.", "Thiết bị nhận đọc phần đầu gói tin để xử lý."),
        "security": {"level": "info", "label": _tr(lang, "Normal traffic", "Lưu lượng thường"), "detail": _tr(lang, "No unusual signs detected.", "Không phát hiện dấu hiệu bất thường.")},
        "wireshark_equiv": f"Frame {byte_len} bytes ({protocols_raw})",
    }


def _build_explained_layers(
    *,
    lang: str,
    layers: dict[str, Any],
    interp: dict[str, Any],
    is_ipv6: bool,
    ip_src: str,
    ip_dst: str,
    ttl: int,
    tcp: dict[str, Any],
    udp: dict[str, Any],
    src_port: int,
    dst_port: int,
    src_mac: str,
    dst_mac: str,
    src_vendor: str,
    dst_vendor: str,
    byte_len: int,
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []

    app_fields: list[dict[str, str]] = [
        {"label_human": _tr(lang, "Task", "Nhiệm vụ của gói"), "meaning_human": interp["plain_summary"], "raw_label": "Info", "raw_value": interp["wireshark_equiv"]},
    ]
    dns = _get_layer(layers, "dns", "mdns")
    if dns:
        qname = str(_first(dns.get("dns_dns_qry_name"), "") or "")
        if qname:
            app_fields.append({"label_human": _tr(lang, "Website queried", "Tên miền được hỏi"), "meaning_human": qname, "raw_label": "dns.qry.name", "raw_value": qname})
        ans = _as_list(dns.get("dns_dns_a")) + _as_list(dns.get("dns_dns_aaaa"))
        if ans:
            app_fields.append({"label_human": _tr(lang, "Returned IP", "IP trả về"), "meaning_human": ", ".join(str(x) for x in ans), "raw_label": "dns.a", "raw_value": ", ".join(str(x) for x in ans)})
    tls = _get_layer(layers, "tls")
    sni = str(_first(tls.get("tls_tls_handshake_extensions_server_name"), "") or "")
    if sni:
        app_fields.append({"label_human": _tr(lang, "Target site (SNI)", "Trang web muốn vào (SNI)"), "meaning_human": sni, "raw_label": "tls.sni", "raw_value": sni})
    http = _get_layer(layers, "http")
    if http:
        m = _first(http.get("http_http_request_method"), "")
        u = _first(http.get("http_http_request_uri"), "")
        if m:
            app_fields.append({"label_human": _tr(lang, "Web action", "Hành động Web"), "meaning_human": f"{m} {u}", "raw_label": "http.request", "raw_value": f"{m} {u}"})

    result.append({
        "layer_id": "app",
        "layer_title": _tr(lang, "1. Application Layer — The Letter Inside", "1. Tầng Ứng Dụng — Nội dung bức thư"),
        "protocol_friendly": interp["protocol_badge"],
        "explanation": interp["what_happened"],
        "fields": app_fields,
    })

    if tcp:
        flags = []
        if _to_bool(tcp.get("tcp_tcp_flags_syn")):
            flags.append(_tr(lang, "SYN (Open)", "SYN (Xin mở)"))
        if _to_bool(tcp.get("tcp_tcp_flags_ack")):
            flags.append(_tr(lang, "ACK (Confirm)", "ACK (Xác nhận)"))
        if _to_bool(tcp.get("tcp_tcp_flags_push")):
            flags.append(_tr(lang, "PSH (Deliver now)", "PSH (Đẩy ngay)"))
        if _to_bool(tcp.get("tcp_tcp_flags_fin")):
            flags.append(_tr(lang, "FIN (Close)", "FIN (Đóng)"))
        if _to_bool(tcp.get("tcp_tcp_flags_reset")):
            flags.append(_tr(lang, "RST (Cut off)", "RST (Ngắt ngay)"))
        src_svc, _ = _port_meaning(src_port, lang)
        dst_svc, _ = _port_meaning(dst_port, lang)
        tcp_len = _to_int(tcp.get("tcp_tcp_len"), 0)
        win = _to_int(tcp.get("tcp_tcp_window_size"), 0)

        result.append({
            "layer_id": "transport",
            "layer_title": _tr(lang, "2. Transport Layer — Reliable Delivery (TCP)", "2. Tầng Vận Chuyển — Giao hàng đảm bảo (TCP)"),
            "protocol_friendly": "TCP",
            "explanation": _tr(lang, "Numbers packets and resends lost pieces so nothing goes missing.", "Đánh số gói tin và tự gửi lại nếu bị thất lạc."),
            "fields": [
                {"label_human": _tr(lang, "Source door", "Cửa gửi"), "meaning_human": src_svc, "raw_label": "tcp.srcport", "raw_value": str(src_port)},
                {"label_human": _tr(lang, "Destination door", "Cửa nhận"), "meaning_human": dst_svc, "raw_label": "tcp.dstport", "raw_value": str(dst_port)},
                {"label_human": _tr(lang, "Control flags", "Cờ điều khiển"), "meaning_human": ", ".join(flags) or _tr(lang, "None", "Không có"), "raw_label": "tcp.flags", "raw_value": str(_first(tcp.get("tcp_tcp_flags_str"), ""))},
                {"label_human": _tr(lang, "Payload size", "Lượng dữ liệu"), "meaning_human": _tr(lang, "Signal only", "Chỉ báo hiệu") if tcp_len == 0 else _tr(lang, f"{tcp_len} bytes", f"{tcp_len} byte"), "raw_label": "tcp.len", "raw_value": str(tcp_len)},
                {"label_human": _tr(lang, "Buffer space", "Bộ đệm còn trống"), "meaning_human": str(win), "raw_label": "tcp.window", "raw_value": str(win)},
            ],
        })
    elif udp:
        src_svc, _ = _port_meaning(src_port, lang)
        dst_svc, _ = _port_meaning(dst_port, lang)
        ulen = _to_int(udp.get("udp_udp_length"), 0)
        result.append({
            "layer_id": "transport",
            "layer_title": _tr(lang, "2. Transport Layer — Express Delivery (UDP)", "2. Tầng Vận Chuyển — Giao hỏa tốc (UDP)"),
            "protocol_friendly": "UDP",
            "explanation": _tr(lang, "Sends packets straight away without waiting for handshake receipts.", "Gửi thẳng đi ngay, không mất thời gian bắt tay."),
            "fields": [
                {"label_human": _tr(lang, "Source door", "Cửa gửi"), "meaning_human": src_svc, "raw_label": "udp.srcport", "raw_value": str(src_port)},
                {"label_human": _tr(lang, "Destination door", "Cửa nhận"), "meaning_human": dst_svc, "raw_label": "udp.dstport", "raw_value": str(dst_port)},
                {"label_human": _tr(lang, "Packet length", "Chiều dài"), "meaning_human": _tr(lang, f"{ulen} bytes", f"{ulen} byte"), "raw_label": "udp.length", "raw_value": str(ulen)},
            ],
        })

    if ip_src or ip_dst:
        _, src_desc = _classify_ip(ip_src, lang)
        _, dst_desc = _classify_ip(ip_dst, lang)
        result.append({
            "layer_id": "network",
            "layer_title": _tr(lang, f"3. Network Layer — Mailing Address ({'IPv6' if is_ipv6 else 'IPv4'})", f"3. Tầng Mạng — Địa chỉ bưu chính ({'IPv6' if is_ipv6 else 'IPv4'})"),
            "protocol_friendly": "IPv6" if is_ipv6 else "IPv4",
            "explanation": _tr(lang, "Carries source and destination addresses so routers guide the packet.", "Ghi địa chỉ người gửi và nhận để các Router chuyển tiếp."),
            "fields": [
                {"label_human": _tr(lang, "Sender zone", "Vùng gửi"), "meaning_human": src_desc, "raw_label": "ip.src", "raw_value": ip_src},
                {"label_human": _tr(lang, "Receiver zone", "Vùng nhận"), "meaning_human": dst_desc, "raw_label": "ip.dst", "raw_value": ip_dst},
                {"label_human": _tr(lang, "Hop limit (TTL)", "Số trạm tối đa (TTL)"), "meaning_human": _describe_ttl(ttl, is_ipv6, lang), "raw_label": "ip.ttl", "raw_value": str(ttl)},
            ],
        })

    if src_mac or dst_mac:
        dst_desc = _tr(lang, "Broadcast to ALL devices on VLAN", "Phát tới MỌI máy trong mạng LAN/VLAN") if dst_mac.lower() == "ff:ff:ff:ff:ff:ff" else (dst_vendor or _tr(lang, "Receiver hardware card", "Card mạng thiết bị nhận"))
        src_desc = src_vendor or _tr(lang, "Sender hardware card", "Card mạng thiết bị gửi")
        result.append({
            "layer_id": "link",
            "layer_title": _tr(lang, "4. Link Layer — Over Wi-Fi / Cable", "4. Tầng Liên Kết — Qua Wi-Fi / Dây mạng"),
            "protocol_friendly": "Ethernet / Wi-Fi",
            "explanation": _tr(lang, "Delivers the frame over the local Wi-Fi or cable hop.", "Vận chuyển gói tin qua sóng Wi-Fi hoặc dây mạng nội bộ."),
            "fields": [
                {"label_human": _tr(lang, "Sender hardware", "Thiết bị phát"), "meaning_human": src_desc, "raw_label": "eth.src", "raw_value": src_mac},
                {"label_human": _tr(lang, "Next-hop hardware", "Thiết bị nhận chặng"), "meaning_human": dst_desc, "raw_label": "eth.dst", "raw_value": dst_mac},
                {"label_human": _tr(lang, "Total frame size", "Tổng kích thước"), "meaning_human": _format_size_human(byte_len, lang), "raw_label": "frame.len", "raw_value": _tr(lang, f"{byte_len} bytes", f"{byte_len} byte")},
            ],
        })

    return result
