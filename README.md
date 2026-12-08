# PacketPlain

**PacketPlain** is a Wireshark-inspired network & Wi-Fi/VLAN activity analyzer that explains **what each packet is doing in plain language** (with real-world analogies) rather than forcing you to read raw numbers, hex bytes, and protocol codes.

## Key Features
- **Plain-English First (with Vietnamese Switch)**: Defaults to clear English and includes a one-click **EN / Tiếng Việt** toggle in the top bar that translates both the UI and all captured/loaded packets.
- **Whole Wi-Fi / VLAN Capture (Promiscuous Mode)**: Captures traffic across your Wi-Fi / VLAN (ARP, DHCP, mDNS, SSDP, broadcasts, and mirrored packets from other devices on the same VLAN), with an option to narrow down to **My Device Only** and a **VLAN Devices** panel listing all detected devices.
- **Simple Two-Pane Activity Feed**: Switch between **Step by Step** and **By Conversation**, with technical details (OSI layers + raw Wireshark line) tucked cleanly inside a collapsible **Deep Dive** section.
- **Live Capture, PCAP Import & Examples**: Supports live capture via `tshark.exe`, `.pcap`/`.pcapng` upload (with pure-Python `.pcap` fallback), and 4 built-in example scenarios.

## Quick Start (Windows Real Wi-Fi / VLAN Capture)
- Double-click `Launch_PacketPlain.bat` (interactive console + opens browser), or `Start_Background.bat` (runs silently in background with no console window).
- To auto-start silently whenever you log in to Windows, run `Enable_AutoStart.bat` (and `Disable_AutoStart.bat` to remove it, `Stop_Background.bat` to stop).
- Or run from terminal:
  ```bash
  python app.py
  ```
  Your browser will open at `http://127.0.0.1:8765`.

## Docker (Auto-Start Background Service)
```bash
docker compose up -d --build
```
Then open `http://127.0.0.1:8765`. The container runs with `restart: unless-stopped` and includes `tshark`.
> **Note on Windows Docker Desktop**: Because Docker Desktop runs inside a Linux VM, `tshark` inside the container only sees container network traffic (plus uploaded `.pcap`/`.pcapng` files and built-in examples). To capture real traffic directly from your Windows Wi-Fi / VLAN adapter, run `Launch_PacketPlain.bat` natively on Windows (or deploy with `network_mode: host` on a Linux host).

## Tests
```bash
python -m unittest discover -s tests -v
```
