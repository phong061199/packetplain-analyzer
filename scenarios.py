"""
Built-in educational packet capture scenarios for PacketPlain,
supporting English (default) and Vietnamese, including multi-device Wi-Fi / VLAN traffic.
"""

from __future__ import annotations

from typing import Any


SCENARIOS: dict[str, dict[str, Any]] = {
    "web_browsing": {
        "id": "web_browsing",
        "title": {"en": "Opening a Secure Website (HTTPS)", "vi": "Mở một trang web bảo mật (HTTPS)"},
        "subtitle": {
            "en": "Watch the full journey: Website lookup → Connection handshake → Security lock → Page download → Clean close",
            "vi": "Xem trọn vẹn: Tìm địa chỉ web → Gõ cửa kết nối → Tạo khóa bảo mật → Tải trang → Đóng kết nối",
        },
        "local_ip": "192.168.1.25",
        "packets": [
            {
                "layers": {
                    "frame": {"frame_frame_number": "1", "frame_frame_len": "72", "frame_frame_time_relative": "0.0000", "frame_frame_time_delta": "0.0000", "frame_frame_protocols": "eth:ethertype:ip:udp:dns"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "8.8.8.8", "ip_ip_ttl": "128"},
                    "udp": {"udp_udp_srcport": "54120", "udp_udp_dstport": "53", "udp_udp_length": "38"},
                    "dns": {"dns_dns_flags_response": False, "dns_dns_qry_name": "vietnix.vn", "dns_dns_qry_type": "1"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "2", "frame_frame_len": "104", "frame_frame_time_relative": "0.0182", "frame_frame_time_delta": "0.0182", "frame_frame_protocols": "eth:ethertype:ip:udp:dns"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "8.8.8.8", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "57"},
                    "udp": {"udp_udp_srcport": "53", "udp_udp_dstport": "54120", "udp_udp_length": "70"},
                    "dns": {"dns_dns_flags_response": True, "dns_dns_flags_rcode": "0", "dns_dns_qry_name": "vietnix.vn", "dns_dns_qry_type": "1", "dns_dns_a": ["103.56.158.174"], "dns_dns_time": "0.0182"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "3", "frame_frame_len": "66", "frame_frame_time_relative": "0.0210", "frame_frame_time_delta": "0.0028", "frame_frame_protocols": "eth:ethertype:ip:tcp"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "103.56.158.174", "ip_ip_ttl": "128"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "58102", "tcp_tcp_dstport": "443", "tcp_tcp_len": "0", "tcp_tcp_window_size": "64240", "tcp_tcp_flags_syn": True, "tcp_tcp_flags_ack": False, "tcp_tcp_flags_str": "······S·"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "4", "frame_frame_len": "66", "frame_frame_time_relative": "0.0365", "frame_frame_time_delta": "0.0155", "frame_frame_protocols": "eth:ethertype:ip:tcp"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "103.56.158.174", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "54"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "443", "tcp_tcp_dstport": "58102", "tcp_tcp_len": "0", "tcp_tcp_window_size": "65160", "tcp_tcp_flags_syn": True, "tcp_tcp_flags_ack": True, "tcp_tcp_flags_str": "····A·S·"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "5", "frame_frame_len": "54", "frame_frame_time_relative": "0.0368", "frame_frame_time_delta": "0.0003", "frame_frame_protocols": "eth:ethertype:ip:tcp"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "103.56.158.174", "ip_ip_ttl": "128"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "58102", "tcp_tcp_dstport": "443", "tcp_tcp_len": "0", "tcp_tcp_window_size": "64240", "tcp_tcp_flags_syn": False, "tcp_tcp_flags_ack": True, "tcp_tcp_flags_str": "····A···"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "6", "frame_frame_len": "571", "frame_frame_time_relative": "0.0379", "frame_frame_time_delta": "0.0011", "frame_frame_protocols": "eth:ethertype:ip:tcp:tls"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "103.56.158.174", "ip_ip_ttl": "128"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "58102", "tcp_tcp_dstport": "443", "tcp_tcp_len": "517", "tcp_tcp_window_size": "64240", "tcp_tcp_flags_ack": True, "tcp_tcp_flags_push": True, "tcp_tcp_flags_str": "···PA···"},
                    "tls": {"tls_tls_handshake_type": "1", "tls_tls_handshake_extensions_server_name": "vietnix.vn"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "7", "frame_frame_len": "1420", "frame_frame_time_relative": "0.0554", "frame_frame_time_delta": "0.0175", "frame_frame_protocols": "eth:ethertype:ip:tcp:tls"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "103.56.158.174", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "54"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "443", "tcp_tcp_dstport": "58102", "tcp_tcp_len": "1366", "tcp_tcp_window_size": "65160", "tcp_tcp_flags_ack": True, "tcp_tcp_flags_push": True, "tcp_tcp_flags_str": "···PA···"},
                    "tls": {"tls_tls_handshake_type": "2"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "8", "frame_frame_len": "1460", "frame_frame_time_relative": "0.0710", "frame_frame_time_delta": "0.0156", "frame_frame_protocols": "eth:ethertype:ip:tcp:tls"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "103.56.158.174", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "54"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "443", "tcp_tcp_dstport": "58102", "tcp_tcp_len": "1406", "tcp_tcp_window_size": "65160", "tcp_tcp_flags_ack": True, "tcp_tcp_flags_push": True, "tcp_tcp_flags_str": "···PA···"},
                    "tls": {"tls_tls_record_content_type": ["23"], "tls_tls_app_data": "encrypted"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "9", "frame_frame_len": "54", "frame_frame_time_relative": "0.1950", "frame_frame_time_delta": "0.1240", "frame_frame_protocols": "eth:ethertype:ip:tcp"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "103.56.158.174", "ip_ip_ttl": "128"},
                    "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "58102", "tcp_tcp_dstport": "443", "tcp_tcp_len": "0", "tcp_tcp_window_size": "64240", "tcp_tcp_flags_fin": True, "tcp_tcp_flags_ack": True, "tcp_tcp_flags_str": "····A··F"},
                }
            },
        ],
    },
    "lan_discovery": {
        "id": "lan_discovery",
        "title": {"en": "Whole Wi-Fi & VLAN Activity (Other Devices)", "vi": "Hoạt động toàn mạng Wi-Fi & VLAN (Nhiều thiết bị)"},
        "subtitle": {
            "en": "See phones, smart TVs, printers, and your router talking on the same Wi-Fi / VLAN",
            "vi": "Xem điện thoại, TV thông minh, máy in và Router giao tiếp trên cùng mạng Wi-Fi / VLAN",
        },
        "local_ip": "192.168.1.25",
        "packets": [
            {
                "layers": {
                    "frame": {"frame_frame_number": "1", "frame_frame_len": "342", "frame_frame_time_relative": "0.0000", "frame_frame_time_delta": "0.0000", "frame_frame_protocols": "eth:ethertype:ip:udp:dhcp"},
                    "eth": {"eth_eth_src": "a4:83:e7:11:22:33", "eth_eth_dst": "ff:ff:ff:ff:ff:ff", "eth_eth_src_oui_resolved": "Apple, Inc."},
                    "ip": {"ip_ip_src": "0.0.0.0", "ip_ip_dst": "255.255.255.255", "ip_ip_ttl": "64"},
                    "udp": {"udp_udp_srcport": "68", "udp_udp_dstport": "67", "udp_udp_length": "308"},
                    "dhcp": {"dhcp_dhcp_option_dhcp": "1", "dhcp_dhcp_option_hostname": "iPhone-Air"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "2", "frame_frame_len": "342", "frame_frame_time_relative": "0.0120", "frame_frame_time_delta": "0.0120", "frame_frame_protocols": "eth:ethertype:ip:udp:dhcp"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "a4:83:e7:11:22:33", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Apple, Inc."},
                    "ip": {"ip_ip_src": "192.168.1.1", "ip_ip_dst": "192.168.1.42", "ip_ip_ttl": "64"},
                    "udp": {"udp_udp_srcport": "67", "udp_udp_dstport": "68", "udp_udp_length": "308"},
                    "dhcp": {"dhcp_dhcp_option_dhcp": "5"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "3", "frame_frame_len": "42", "frame_frame_time_relative": "0.0300", "frame_frame_time_delta": "0.0180", "frame_frame_protocols": "eth:ethertype:arp"},
                    "eth": {"eth_eth_src": "a4:83:e7:11:22:33", "eth_eth_dst": "ff:ff:ff:ff:ff:ff", "eth_eth_src_oui_resolved": "Apple, Inc."},
                    "arp": {"arp_arp_opcode": "1", "arp_arp_src_proto_ipv4": "192.168.1.42", "arp_arp_dst_proto_ipv4": "192.168.1.1"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "4", "frame_frame_len": "60", "frame_frame_time_relative": "0.0315", "frame_frame_time_delta": "0.0015", "frame_frame_protocols": "eth:ethertype:arp"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "a4:83:e7:11:22:33", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Apple, Inc."},
                    "arp": {"arp_arp_opcode": "2", "arp_arp_src_proto_ipv4": "192.168.1.1", "arp_arp_dst_proto_ipv4": "192.168.1.42"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "5", "frame_frame_len": "112", "frame_frame_time_relative": "0.0640", "frame_frame_time_delta": "0.0325", "frame_frame_protocols": "eth:ethertype:ip:udp:ssdp"},
                    "eth": {"eth_eth_src": "bc:30:7d:aa:bb:cc", "eth_eth_dst": "01:00:5e:7f:ff:fa", "eth_eth_src_oui_resolved": "Samsung Electronics"},
                    "ip": {"ip_ip_src": "192.168.1.58", "ip_ip_dst": "239.255.255.250", "ip_ip_ttl": "4"},
                    "udp": {"udp_udp_srcport": "51900", "udp_udp_dstport": "1900", "udp_udp_length": "78"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "6", "frame_frame_len": "88", "frame_frame_time_relative": "0.0850", "frame_frame_time_delta": "0.0210", "frame_frame_protocols": "eth:ethertype:ip:udp:mdns"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "01:00:5e:00:00:fb", "eth_eth_src_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "224.0.0.251", "ip_ip_ttl": "255"},
                    "udp": {"udp_udp_srcport": "5353", "udp_udp_dstport": "5353", "udp_udp_length": "54"},
                    "mdns": {"dns_dns_flags_response": False, "dns_dns_qry_name": "_ipp._tcp.local", "dns_dns_qry_type": "12"},
                }
            },
        ],
    },
    "security_alerts": {
        "id": "security_alerts",
        "title": {"en": "Network Problems & Security Warnings", "vi": "Sự cố mạng & Cảnh báo bảo mật"},
        "subtitle": {
            "en": "Spots unencrypted logins, lost packets, missing websites, and blocked connections",
            "vi": "Phát hiện web không mã hóa, rớt gói gửi lại, lỗi tên miền và từ chối kết nối",
        },
        "local_ip": "192.168.1.25",
        "packets": [
            {
                "layers": {
                    "frame": {"frame_frame_number": "1", "frame_frame_len": "210", "frame_frame_time_relative": "0.0000", "frame_frame_time_delta": "0.0000", "frame_frame_protocols": "eth:ethertype:ip:tcp:http"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "93.184.216.34", "ip_ip_ttl": "128"},
                    "tcp": {"tcp_tcp_stream": "10", "tcp_tcp_srcport": "51234", "tcp_tcp_dstport": "80", "tcp_tcp_len": "156", "tcp_tcp_window_size": "64240", "tcp_tcp_flags_ack": True, "tcp_tcp_flags_push": True, "tcp_tcp_flags_str": "···PA···"},
                    "http": {"http_http_request_method": "POST", "http_http_request_uri": "/login", "http_http_host": "legacy-portal.example.com"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "2", "frame_frame_len": "98", "frame_frame_time_relative": "0.0410", "frame_frame_time_delta": "0.0410", "frame_frame_protocols": "eth:ethertype:ip:udp:dns"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "8.8.8.8", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "57"},
                    "udp": {"udp_udp_srcport": "53", "udp_udp_dstport": "52001", "udp_udp_length": "64"},
                    "dns": {"dns_dns_flags_response": True, "dns_dns_flags_rcode": "3", "dns_dns_qry_name": "missing-site-123.com", "dns_dns_qry_type": "1"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "3", "frame_frame_len": "1420", "frame_frame_time_relative": "0.4900", "frame_frame_time_delta": "0.4490", "frame_frame_protocols": "eth:ethertype:ip:tcp"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "104.20.23.154", "ip_ip_ttl": "128"},
                    "tcp": {"tcp_tcp_stream": "11", "tcp_tcp_srcport": "55011", "tcp_tcp_dstport": "443", "tcp_tcp_len": "1366", "tcp_tcp_window_size": "64240", "tcp_tcp_flags_ack": True, "tcp_tcp_flags_push": True, "tcp_tcp_analysis_retransmission": True, "tcp_tcp_flags_str": "···PA···"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "4", "frame_frame_len": "54", "frame_frame_time_relative": "0.5120", "frame_frame_time_delta": "0.0220", "frame_frame_protocols": "eth:ethertype:ip:tcp"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "45.33.32.156", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "52"},
                    "tcp": {"tcp_tcp_stream": "12", "tcp_tcp_srcport": "22", "tcp_tcp_dstport": "59012", "tcp_tcp_len": "0", "tcp_tcp_window_size": "0", "tcp_tcp_flags_reset": True, "tcp_tcp_flags_ack": True, "tcp_tcp_flags_str": "····AR··"},
                }
            },
        ],
    },
    "ping_and_quic": {
        "id": "ping_and_quic",
        "title": {"en": "Speed Check (Ping) & Fast Video Streaming", "vi": "Kiểm tra mạng (Ping) & Xem video siêu tốc"},
        "subtitle": {
            "en": "Understand how Ping tests connectivity and how YouTube/Google stream over modern HTTP/3",
            "vi": "Hiểu cách lệnh Ping đo kết nối và cách YouTube/Google truyền video tốc độ cao",
        },
        "local_ip": "192.168.1.25",
        "packets": [
            {
                "layers": {
                    "frame": {"frame_frame_number": "1", "frame_frame_len": "74", "frame_frame_time_relative": "0.0000", "frame_frame_time_delta": "0.0000", "frame_frame_protocols": "eth:ethertype:ip:icmp"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "1.1.1.1", "ip_ip_ttl": "128"},
                    "icmp": {"icmp_icmp_type": "8", "icmp_icmp_code": "0"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "2", "frame_frame_len": "74", "frame_frame_time_relative": "0.0094", "frame_frame_time_delta": "0.0094", "frame_frame_protocols": "eth:ethertype:ip:icmp"},
                    "eth": {"eth_eth_src": "d0:ec:35:4e:24:d6", "eth_eth_dst": "04:ea:56:23:3a:1b", "eth_eth_src_oui_resolved": "Cisco Systems, Inc", "eth_eth_dst_oui_resolved": "Intel Corporate"},
                    "ip": {"ip_ip_src": "1.1.1.1", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "58"},
                    "icmp": {"icmp_icmp_type": "0", "icmp_icmp_code": "0"},
                }
            },
            {
                "layers": {
                    "frame": {"frame_frame_number": "3", "frame_frame_len": "1292", "frame_frame_time_relative": "0.0450", "frame_frame_time_delta": "0.0356", "frame_frame_protocols": "eth:ethertype:ip:udp:quic"},
                    "eth": {"eth_eth_src": "04:ea:56:23:3a:1b", "eth_eth_dst": "d0:ec:35:4e:24:d6", "eth_eth_src_oui_resolved": "Intel Corporate", "eth_eth_dst_oui_resolved": "Cisco Systems, Inc"},
                    "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "142.250.190.46", "ip_ip_ttl": "128"},
                    "udp": {"udp_udp_srcport": "61234", "udp_udp_dstport": "443", "udp_udp_length": "1258"},
                    "quic": {"quic_quic_long_packet_type": "0"},
                }
            },
        ],
    },
}


def list_scenarios(lang: str = "en") -> list[dict[str, Any]]:
    """Return scenario metadata list in requested language ('en' or 'vi')."""
    key = "vi" if lang == "vi" else "en"
    return [
        {"id": s["id"], "title": s["title"][key], "subtitle": s["subtitle"][key], "count": len(s["packets"])}
        for s in SCENARIOS.values()
    ]
