#!/usr/bin/env python3
"""Recupera a senha (PSK) de uma rede Wi-Fi salva no sistema (Linux / NetworkManager).

USO:
  sudo python3 recover_wifi_password.py --ssid Vinicius306
  sudo python3 recover_wifi_password.py --listar

MÉTODOS:
  1. nmcli: tenta "nmcli -g 802-11-wireless-security.psk connection show <SSID>"
  2. Arquivos NetworkManager: /etc/NetworkManager/system-connections/*.nmconnection ou *.conf
     - Procura linhas psk= ou password= dentro de seções [wifi-security]
  3. wpa_supplicant: /etc/wpa_supplicant/*.conf procurando network={ ssid="..." psk="..." }

ATENÇÃO: Use apenas para recuperar senhas de redes que são SUAS ou para as quais você tem permissão.

Saída:
  JSON com campos: ssid, password, source, warnings
Código de saída:
  0 sucesso (mesmo que não encontre)
"""
from __future__ import annotations
import subprocess
import shutil
import argparse
import json
import os
import re
from typing import Optional, List, Dict

Result = Dict[str, str]

NMCLI_PSK_FIELD = "802-11-wireless-security.psk"

NETWORKMGR_DIR = "/etc/NetworkManager/system-connections"
WPASUPPLICANT_DIR = "/etc/wpa_supplicant"

SSID_RE = re.compile(r'^(id|ssid)=([^\n]+)$')
PSK_RE = re.compile(r'^(psk|password)=(.+)$')
WPA_NETWORK_BLOCK_RE = re.compile(r'network=\{([^}]*)\}', re.DOTALL)
WPA_SSID_RE = re.compile(r'ssid="([^"]+)"')
WPA_PSK_RE = re.compile(r'psk="([^"]+)"')


def run_cmd(cmd: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=10)

def available(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def recover_nmcli(ssid: str) -> Optional[Result]:
    """Tenta recuperar PSK procurando por conexões cujo SSID interno corresponda.

    O nome da conexão (connection.id) pode ser diferente do SSID real. Então:
      1. Lista todas as conexões wifi
      2. Para cada uma, lê 802-11-wireless.ssid
      3. Se igual ao alvo, extrai PSK.
    """
    if not available("nmcli"):
        return None
    # Lista conexões wifi (NAME:TYPE)
    try:
        cp_list = run_cmd(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"])
    except Exception:
        return None
    if cp_list.returncode != 0:
        return None
    candidates = []
    for line in cp_list.stdout.splitlines():
        if not line:
            continue
        name_type = line.split(":")
        if len(name_type) == 2 and name_type[1] == "wifi":
            candidates.append(name_type[0])
    # Itera e compara SSID interno
    for name in candidates:
        try:
            cp_show = run_cmd(["nmcli", "connection", "show", name])
        except Exception:
            continue
        if cp_show.returncode != 0:
            continue
        ssid_line = None
        psk_line = None
        for l in cp_show.stdout.splitlines():
            if l.strip().startswith("802-11-wireless.ssid:"):
                ssid_line = l.split(":", 1)[1].strip()
            if l.strip().startswith("802-11-wireless-security.psk:"):
                psk_line = l.split(":", 1)[1].strip()
        if ssid_line == ssid and psk_line and psk_line != "<hidden>":
            return {"ssid": ssid, "password": psk_line, "source": f"nmcli:{name}"}
        # Se SSID igual e psK oculto, tentar -g campo direto (se flags permitirem)
        if ssid_line == ssid and (not psk_line or psk_line == "<hidden>"):
            try:
                cp_psk = run_cmd(["nmcli", "-g", NMCLI_PSK_FIELD, "connection", "show", name])
                if cp_psk.returncode == 0:
                    psk_val = cp_psk.stdout.strip()
                    if psk_val and psk_val != "<hidden>":
                        return {"ssid": ssid, "password": psk_val, "source": f"nmcli:{name}"}
            except Exception:
                pass
    return None


def list_connections_nmcli() -> List[str]:
    if not available("nmcli"):
        return []
    try:
        cp = run_cmd(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"])
    except Exception:
        return []
    if cp.returncode != 0:
        return []
    ssids = []
    for line in cp.stdout.splitlines():
        if not line:
            continue
        name_type = line.split(":")
        if len(name_type) == 2 and name_type[1] == "wifi":
            ssids.append(name_type[0])
    return ssids


def recover_from_files(ssid: str) -> Optional[Result]:
    if not os.path.isdir(NETWORKMGR_DIR):
        return None
    try:
        for fname in os.listdir(NETWORKMGR_DIR):
            if not fname.endswith((".nmconnection", ".conf")):
                continue
            path = os.path.join(NETWORKMGR_DIR, fname)
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue
            # Check if this file matches the SSID by id= or ssid=
            if f"id={ssid}" not in content and f"ssid={ssid}" not in content:
                continue
            # Look for wifi-security section lines
            psk_match = None
            for line in content.splitlines():
                line = line.strip()
                m = PSK_RE.match(line)
                if m:
                    psk_match = m.group(2).strip()
                    break
            if psk_match:
                return {"ssid": ssid, "password": psk_match, "source": path}
    except Exception:
        return None
    return None


def recover_from_wpasupplicant(ssid: str) -> Optional[Result]:
    if not os.path.isdir(WPASUPPLICANT_DIR):
        return None
    try:
        for fname in os.listdir(WPASUPPLICANT_DIR):
            if not fname.endswith(".conf"):
                continue
            path = os.path.join(WPASUPPLICANT_DIR, fname)
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception:
                continue
            for block in WPA_NETWORK_BLOCK_RE.findall(content):
                ssid_m = WPA_SSID_RE.search(block)
                if not ssid_m:
                    continue
                if ssid_m.group(1) != ssid:
                    continue
                psk_m = WPA_PSK_RE.search(block)
                if psk_m:
                    return {"ssid": ssid, "password": psk_m.group(1), "source": path}
    except Exception:
        return None
    return None


def recover(ssid: str) -> Dict[str, str]:
    warnings: List[str] = []
    for method in (recover_nmcli, recover_from_files, recover_from_wpasupplicant):
        try:
            res = method(ssid)
        except Exception as e:
            warnings.append(f"Erro em {method.__name__}: {e}")
            res = None
        if res:
            res["warnings"] = "; ".join(warnings) if warnings else ""
            return res
    # Adiciona dica extra se SSID não está entre conexões salvas
    saved = list_connections_nmcli()
    extra = ""
    if ssid not in saved:
        extra = f"SSID '{ssid}' não está salvo neste host. Conecte-se uma vez para armazenar a senha."
    warning_text = "; ".join(warnings) if warnings else "Não encontrado. Talvez não esteja salvo localmente, protegido por keyring ou rede corporativa (EAP)."
    if extra:
        warning_text = warning_text + " " + extra
    return {"ssid": ssid, "password": "", "source": "", "warnings": warning_text}


def main() -> int:
    parser = argparse.ArgumentParser(description="Recuperar senha (PSK) de uma rede Wi-Fi salva.")
    parser.add_argument("--ssid", help="Nome (SSID) da rede a recuperar")
    parser.add_argument("--listar", action="store_true", help="Listar conexões Wi-Fi conhecidas (nmcli)")
    parser.add_argument("--json", action="store_true", help="Saída JSON pura")
    args = parser.parse_args()

    if args.listar:
        ssids = list_connections_nmcli()
        if args.json:
            print(json.dumps({"ssids": ssids}, ensure_ascii=False, indent=2))
        else:
            if not ssids:
                print("Nenhuma conexão Wi-Fi listada.")
            else:
                print("Conexões Wi-Fi salvas:")
                for s in ssids:
                    print(f" - {s}")
        return 0

    if not args.ssid:
        print("É necessário informar --ssid ou usar --listar.", file=sys.stderr)
        return 2

    result = recover(args.ssid)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        if result.get("password"):
            print(f"SSID: {result['ssid']}\nSenha (PSK): {result['password']}\nFonte: {result['source']}")
        else:
            print(f"Não encontrado para SSID '{result['ssid']}'. {result.get('warnings','')}\nDicas: \n - Verifique se você executou com sudo.\n - A rede pode usar autenticação corporativa (sem PSK simples).\n - Pode não estar salva neste host.")
    return 0

if __name__ == "__main__":
    import sys
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Interrompido", file=sys.stderr)
        raise SystemExit(130)
