"""Unit tests for PacketPlain bilingual explainer, VLAN discovery, scenarios, and PCAP fallback."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from explainer import SessionContext, explain_ek_packet
from pcap_fallback import parse_pcap_bytes
from scenarios import SCENARIOS, list_scenarios


class TestPacketPlain(unittest.TestCase):
    def test_english_default_and_vietnamese_translation(self) -> None:
        dns_resp = {
            "layers": {
                "frame": {"frame_frame_number": "1", "frame_frame_len": "104", "frame_frame_protocols": "eth:ip:udp:dns"},
                "ip": {"ip_ip_src": "8.8.8.8", "ip_ip_dst": "192.168.1.25", "ip_ip_ttl": "57"},
                "udp": {"udp_udp_srcport": "53", "udp_udp_dstport": "54000", "udp_udp_length": "70"},
                "dns": {
                    "dns_dns_flags_response": True,
                    "dns_dns_flags_rcode": "0",
                    "dns_dns_qry_name": "vietnix.vn",
                    "dns_dns_a": ["103.56.158.174"],
                },
            }
        }
        syn_pkt = {
            "layers": {
                "frame": {"frame_frame_number": "2", "frame_frame_len": "66", "frame_frame_protocols": "eth:ip:tcp"},
                "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "103.56.158.174", "ip_ip_ttl": "128"},
                "tcp": {"tcp_tcp_stream": "1", "tcp_tcp_srcport": "58100", "tcp_tcp_dstport": "443", "tcp_tcp_flags_syn": True, "tcp_tcp_flags_ack": False},
            }
        }

        ctx_en = SessionContext(local_ips={"192.168.1.25"})
        dns_en = explain_ek_packet(dns_resp, ctx_en, lang="en")
        syn_en = explain_ek_packet(syn_pkt, ctx_en, lang="en")
        self.assertEqual(dns_en["who_from"], "Google Directory Server")
        self.assertEqual(dns_en["who_to"], "My Device")
        self.assertEqual(syn_en["who_to"], "vietnix.vn")
        self.assertIn("Step 1/3", syn_en["headline"])

        ctx_vi = SessionContext(local_ips={"192.168.1.25"})
        dns_vi = explain_ek_packet(dns_resp, ctx_vi, lang="vi")
        syn_vi = explain_ek_packet(syn_pkt, ctx_vi, lang="vi")
        self.assertEqual(dns_vi["who_from"], "Máy chủ danh bạ Google")
        self.assertEqual(dns_vi["who_to"], "Máy của bạn")
        self.assertEqual(syn_vi["who_to"], "vietnix.vn")
        self.assertIn("Bước 1/3", syn_vi["headline"])

    def test_vlan_device_discovery_tracks_other_devices(self) -> None:
        sc = SCENARIOS["lan_discovery"]
        ctx = SessionContext(local_ips={sc["local_ip"]})
        results = [explain_ek_packet(p, ctx, lang="en") for p in sc["packets"]]

        self.assertTrue(any(p["involves_other_vlan"] for p in results))
        self.assertIn("192.168.1.42", ctx.devices)
        self.assertIn("192.168.1.58", ctx.devices)
        self.assertFalse(ctx.devices["192.168.1.42"]["is_self"])
        self.assertEqual(ctx.devices["192.168.1.58"]["vendor"], "Samsung Electronics")

    def test_security_warnings_http_and_retransmission(self) -> None:
        ctx = SessionContext(local_ips={"192.168.1.25"})
        http_pkt = {
            "layers": {
                "frame": {"frame_frame_number": "1", "frame_frame_len": "180", "frame_frame_protocols": "eth:ip:tcp:http"},
                "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "93.184.216.34", "ip_ip_ttl": "128"},
                "tcp": {"tcp_tcp_srcport": "51000", "tcp_tcp_dstport": "80", "tcp_tcp_len": "120", "tcp_tcp_flags_ack": True, "tcp_tcp_flags_push": True},
                "http": {"http_http_request_method": "POST", "http_http_request_uri": "/login", "http_http_host": "example.com"},
            }
        }
        explained_http = explain_ek_packet(http_pkt, ctx, lang="en")
        self.assertEqual(explained_http["category"], "web_plain")
        self.assertEqual(explained_http["security"]["level"], "warn")
        self.assertIn("WITHOUT a lock", explained_http["headline"])

        retrans_pkt = {
            "layers": {
                "frame": {"frame_frame_number": "2", "frame_frame_len": "1420", "frame_frame_protocols": "eth:ip:tcp"},
                "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "93.184.216.34", "ip_ip_ttl": "128"},
                "tcp": {"tcp_tcp_srcport": "51000", "tcp_tcp_dstport": "443", "tcp_tcp_len": "1366", "tcp_tcp_analysis_retransmission": True},
            }
        }
        explained_retrans = explain_ek_packet(retrans_pkt, ctx, lang="en")
        self.assertEqual(explained_retrans["category"], "warning")
        self.assertIn("resend", explained_retrans["headline"].lower())

    def test_all_builtin_scenarios_bilingual(self) -> None:
        self.assertEqual(len(list_scenarios("en")), len(SCENARIOS))
        self.assertEqual(len(list_scenarios("vi")), len(SCENARIOS))
        for lang in ("en", "vi"):
            for sc_id, sc in SCENARIOS.items():
                ctx = SessionContext(local_ips={sc["local_ip"]})
                for raw in sc["packets"]:
                    explained = explain_ek_packet(raw, ctx, lang=lang)
                    self.assertTrue(explained["headline"], f"Empty headline in {sc_id}/{lang}")
                    self.assertTrue(explained["story"]["analogy"], f"Empty analogy in {sc_id}/{lang}")
                    self.assertGreaterEqual(len(explained["layers"]), 2, f"Missing layers in {sc_id}/{lang}")

    def test_pure_python_pcap_fallback(self) -> None:
        eth = bytes.fromhex("d0ec354e24d604ea56233a1b0800")
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, 40, 1, 0, 128, 6, 0,
            bytes([192, 168, 1, 25]),
            bytes([104, 20, 23, 154]),
        )
        tcp_hdr = struct.pack("!HHIIHHHH", 54321, 443, 1000, 0, (5 << 12) | 0x02, 64240, 0, 0)
        frame = eth + ip_hdr + tcp_hdr
        global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        pkt_hdr = struct.pack("<IIII", 1700000000, 0, len(frame), len(frame))

        docs = parse_pcap_bytes(global_hdr + pkt_hdr + frame)
        self.assertEqual(len(docs), 1)
        ctx = SessionContext(local_ips={"192.168.1.25"})
        explained = explain_ek_packet(docs[0], ctx, lang="en")
        self.assertEqual(explained["category"], "handshake")
        self.assertIn("Step 1/3", explained["headline"])

    def test_multi_pdu_list_layers_and_lang_switch(self) -> None:
        from app import CaptureManager

        multi_tls_pkt = {
            "layers": {
                "frame": {"frame_frame_number": "9", "frame_frame_len": "1460", "frame_frame_protocols": "eth:ip:tcp:tls"},
                "ip": {"ip_ip_src": "192.168.1.25", "ip_ip_dst": "142.250.190.78", "ip_ip_ttl": "128"},
                "tcp": {"tcp_tcp_stream": "4", "tcp_tcp_srcport": "55000", "tcp_tcp_dstport": "443", "tcp_tcp_len": "1406"},
                "tls": [
                    {"tls_tls_record_content_type": "22", "tls_tls_handshake_type": "2"},
                    {"tls_tls_record_content_type": "23", "tls_tls_record_length": "1200"},
                ],
            }
        }
        mgr = CaptureManager()
        mgr._append_raw(multi_tls_pkt)
        vi_res = mgr.set_lang("vi")
        en_res = mgr.set_lang("en")
        self.assertTrue(vi_res["ok"])
        self.assertTrue(en_res["ok"])
        self.assertEqual(len(vi_res["packets"]), 1)
        self.assertEqual(len(en_res["packets"]), 1)
        self.assertEqual(vi_res["packets"][0]["category"], "web_secure")
        self.assertEqual(en_res["packets"][0]["category"], "web_secure")


if __name__ == "__main__":
    unittest.main()
