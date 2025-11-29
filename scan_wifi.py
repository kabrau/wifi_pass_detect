#!/usr/bin/env python3
"""Wi-Fi network scanner for Linux.

Tries methods in order:
1. nmcli
2. iwlist (requires sudo sometimes)
3. iw (requires sudo sometimes)

Outputs table by default; can output JSON.

Usage:
  python scan_wifi.py            # table output
  python scan_wifi.py --json     # JSON output
  python scan_wifi.py --limit 10 # limit number of networks shown
  python scan_wifi.py --interface wlan0  # specify interface

Exit codes:
  0 success (even if zero networks found)
  2 unsupported OS / no scanning tools
"""
from __future__ import annotations
import subprocess
import json
import re
import shutil
import sys
import argparse
from typing import List, Dict, Optional

Network = Dict[str, Optional[str]]

NMCLI_COLUMNS = [
    "IN-USE", "SSID", "BSSID", "CHAN", "FREQ", "SIGNAL", "SECURITY"
]

def run_cmd(cmd: List[str], timeout: int = 8) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

def available(cmd: str) -> bool:
    return shutil.which(cmd) is not None

def get_networks_nmcli(interface: Optional[str]) -> List[Network]:
    """Scan using nmcli with a custom separator to avoid BSSID colon conflicts."""
    if not available("nmcli"):
        return []
    separator = "|"
    fields = ",".join(NMCLI_COLUMNS)
    base_cmd = ["nmcli", "-t", f"--separator", separator, "-f", fields, "device", "wifi", "list"]
    if interface:
        base_cmd.extend(["ifname", interface])
    try:
        cp = run_cmd(base_cmd)
    except Exception:
        return []
    if cp.returncode != 0:
        return []
    networks: List[Network] = []
    for raw_line in cp.stdout.strip().splitlines():
        if not raw_line:
            continue
        parts = raw_line.split(separator)
        if len(parts) < len(NMCLI_COLUMNS):
            parts += [None] * (len(NMCLI_COLUMNS) - len(parts))
        data = dict(zip(NMCLI_COLUMNS, parts))
        networks.append({
            "ssid": (data.get("SSID") or None) or None,
            "bssid": data.get("BSSID") or None,
            "signal": data.get("SIGNAL") or None,
            "security": data.get("SECURITY") or None,
            "channel": data.get("CHAN") or None,
            "frequency": data.get("FREQ") or None,
            "in_use": data.get("IN-USE") == "*"
        })
    return networks

IWLIST_CELL_RE = re.compile(r"Cell \d+ - Address: (?P<bssid>[0-9A-Fa-f:]{17})")
IWLIST_CHANNEL_RE = re.compile(r"Channel:(?P<chan>\d+)")
IWLIST_FREQ_RE = re.compile(r"Frequency:(?P<freq>[^ ]+)")
IWLIST_QUALITY_RE = re.compile(r"Quality=(?P<quality>\d+)/(\d+) *Signal level=(?P<signal>[-\d]+) *dBm")
IWLIST_ESSID_RE = re.compile(r"ESSID:\"(?P<ssid>.*)\"")
IWLIST_ENC_RE = re.compile(r"Encryption key:(?P<enc>on|off)")
IWLIST_WPA_RE = re.compile(r"IE: WPA"),

def get_networks_iwlist(interface: Optional[str]) -> List[Network]:
    if not available("iwlist"):
        return []
    iface = interface or infer_wifi_interface()
    if not iface:
        return []
    try:
        cp = run_cmd(["iwlist", iface, "scan"], timeout=15)
    except Exception:
        return []
    if cp.returncode != 0:
        return []
    text = cp.stdout
    cells = text.split("Cell ")
    networks: List[Network] = []
    for chunk in cells[1:]:  # skip first part before first Cell
        bssid_match = IWLIST_CELL_RE.search("Cell " + chunk)
        ssid_match = IWLIST_ESSID_RE.search(chunk)
        chan_match = IWLIST_CHANNEL_RE.search(chunk)
        freq_match = IWLIST_FREQ_RE.search(chunk)
        quality_match = IWLIST_QUALITY_RE.search(chunk)
        enc_match = IWLIST_ENC_RE.search(chunk)
        security = []
        if enc_match and enc_match.group("enc") == "on":
            # Very naive; iwlist output includes IE: WPA / WPA2
            if "WPA2" in chunk:
                security.append("WPA2")
            elif "WPA" in chunk:
                security.append("WPA")
            else:
                security.append("WEP/WPA?")
        else:
            security.append("OPEN")
        networks.append({
            "ssid": ssid_match.group("ssid") if ssid_match else None,
            "bssid": bssid_match.group("bssid") if bssid_match else None,
            "signal": quality_match.group("signal") if quality_match else None,
            "security": "/".join(security),
            "channel": chan_match.group("chan") if chan_match else None,
            "frequency": freq_match.group("freq") if freq_match else None,
            "in_use": False
        })
    return networks

def get_networks_iw(interface: Optional[str]) -> List[Network]:
    if not available("iw"):
        return []
    iface = interface or infer_wifi_interface()
    if not iface:
        return []
    try:
        # iw dev wlan0 scan produces large output
        cp = run_cmd(["iw", "dev", iface, "scan"], timeout=20)
    except Exception:
        return []
    if cp.returncode != 0:
        return []
    networks: List[Network] = []
    blocks = cp.stdout.splitlines()
    current: Network = {}
    for line in blocks:
        line = line.strip()
        if line.startswith("BSS ") and ("(on" in line or True):
            # Save previous
            if current.get("bssid"):
                networks.append(current)
            bssid = line.split()[1]
            current = {"bssid": bssid, "ssid": None, "signal": None, "security": None, "channel": None, "frequency": None, "in_use": False}
        elif line.startswith("SSID: "):
            current["ssid"] = line[6:] or None
        elif line.startswith("signal: "):
            current["signal"] = line.split()[1]
        elif line.startswith("DS Parameter set: channel "):
            current["channel"] = line.split()[-1]
        elif line.startswith("freq: "):
            current["frequency"] = line.split()[1]
        elif line.startswith("RSN:") or line.startswith("WPA:"):
            # accumulate simple security label
            sec = current.get("security") or ""
            if "WPA2" in line or "RSN" in line:
                sec = (sec + "/WPA2").strip("/")
            elif "WPA" in line:
                sec = (sec + "/WPA").strip("/")
            current["security"] = sec
    if current.get("bssid"):
        networks.append(current)
    # Fill missing security
    for n in networks:
        if not n.get("security"):
            n["security"] = "OPEN?"
    return networks

def infer_wifi_interface() -> Optional[str]:
    # Quick guess using nmcli or iw dev
    if available("nmcli"):
        try:
            cp = run_cmd(["nmcli", "device", "status"])
            if cp.returncode == 0:
                for line in cp.stdout.splitlines():
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == "wifi":
                        return parts[0]
        except Exception:
            pass
    if available("iw"):
        try:
            cp = run_cmd(["iw", "dev"])
            if cp.returncode == 0:
                for line in cp.stdout.splitlines():
                    line = line.strip()
                    if line.startswith("Interface "):
                        return line.split()[1]
        except Exception:
            pass
    return None

def dedupe(networks: List[Network]) -> List[Network]:
    seen = {}
    for net in networks:
        key = (net.get("bssid"), net.get("ssid"))
        if key not in seen:
            seen[key] = net
        else:
            # merge signal if better
            old = seen[key]
            try:
                if net.get("signal") and old.get("signal"):
                    if int(net["signal"]) > int(old["signal"]):
                        old["signal"] = net["signal"]
            except Exception:
                pass
    return list(seen.values())

def sort_networks(networks: List[Network]) -> List[Network]:
    def sig(n: Network) -> int:
        try:
            return int(n.get("signal") or -999)
        except Exception:
            return -999
    return sorted(networks, key=sig, reverse=True)

def scan(interface: Optional[str]) -> List[Network]:
    nets = []
    nets += get_networks_nmcli(interface)
    if not nets:
        nets += get_networks_iwlist(interface)
    if not nets:
        nets += get_networks_iw(interface)
    nets = dedupe(nets)
    nets = sort_networks(nets)
    return nets

def format_table(networks: List[Network], limit: Optional[int]) -> str:
    if not networks:
        return "Nenhuma rede encontrada."
    cols = ["SSID","BSSID","SINAL","SEGURANÇA","CANAL","FREQ"]
    data_rows = []
    for n in (networks[:limit] if limit else networks):
        data_rows.append([
            (n.get("ssid") or "<oculto>")[:32],
            n.get("bssid") or "-",
            n.get("signal") or "-",
            (n.get("security") or "-")[:14],
            n.get("channel") or "-",
            n.get("frequency") or "-",
        ])
    widths = [max(len(str(row[i])) for row in [cols]+data_rows) for i in range(len(cols))]
    def fmt_row(row):
        return " | ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row))
    lines = [fmt_row(cols), "-+-".join("-"*w for w in widths)]
    lines.extend(fmt_row(r) for r in data_rows)
    return "\n".join(lines)

def main() -> int:
    parser = argparse.ArgumentParser(description="Listar redes Wi-Fi disponíveis.")
    parser.add_argument("--json", action="store_true", help="Saída em JSON")
    parser.add_argument("--interface", "-i", help="Interface Wi-Fi (ex: wlan0)")
    parser.add_argument("--limit", type=int, help="Limitar número de redes exibidas")
    args = parser.parse_args()

    networks = scan(args.interface)

    if args.json:
        out = json.dumps(networks[:args.limit] if args.limit else networks, ensure_ascii=False, indent=2)
        print(out)
    else:
        print(format_table(networks, args.limit))
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Interrompido", file=sys.stderr)
        raise SystemExit(130)
