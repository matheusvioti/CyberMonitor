# =============================================================
# CyberMonitor - arp_monitor2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import time
import re
import platform
import subprocess
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import pasta_logs

def executar_comando(cmd, timeout=15):
    enc = "cp850" if platform.system() == "Windows" else "utf-8"
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
            encoding=enc, errors="replace", timeout=timeout,
            shell=True, check=False)
        return r.stdout + (("\n" + r.stderr) if r.stderr else "")
    except Exception:
        return ""

def _gateway_atual():
    if platform.system() == "Windows":
        saida = executar_comando("ipconfig")
        for linha in saida.splitlines():
            if "gateway" in linha.lower() and ":" in linha:
                valor = linha.split(":", 1)[1].strip()
                if valor.count(".") == 3:
                    return valor
        return None
    else:
        saida = executar_comando("ip route | awk '/default/ {print $3}'")
        saida = saida.strip()
        if saida and saida.count(".") == 3:
            return saida
        return None

def _mac_do_ip(ip):
    if platform.system() == "Windows":
        saida = executar_comando("arp -a")
        for linha in saida.splitlines():
            if ip in linha:
                match = re.search(r"([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}", linha)
                if match:
                    return match.group(0).lower().replace("-", ":")
        return None
    else:
        saida = executar_comando("ip neigh show")
        for linha in saida.splitlines():
            if linha.startswith(ip + " "):
                match = re.search(r"lladdr ([0-9a-fA-F:]{17})", linha)
                if match:
                    return match.group(1).lower()
        return None

def _normalizar_mac(mac):
    if not mac:
        return mac
    return mac.lower().replace("-", ":")

def _registrar_alerta(ip, mac_antigo, mac_novo):
    try:
        pasta_logs_dir = pasta_logs()
        caminho = os.path.join(pasta_logs_dir, "arp_alerts.jsonl")
        entrada = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "ip": ip,
            "mac_antigo": mac_antigo,
            "mac_novo": mac_novo,
            "tipo": "arp_spoofing",
        }
        with open(caminho, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
    except Exception:
        pass

def monitorar(intervalo=5, callback=None):
    print(f"[ARP] Monitorando ARP a cada {intervalo}s...")
    print("[ARP] Pressione Ctrl+C para parar.")
    gateway = _gateway_atual()
    if not gateway:
        print("[ARP] Gateway nao encontrado. Abortando.")
        return
    mac_esperado = _normalizar_mac(_mac_do_ip(gateway))
    print(f"[ARP] Gateway: {gateway} | MAC esperado: {mac_esperado}")
    historico = {gateway: mac_esperado}

    while True:
        try:
            time.sleep(intervalo)
            mac_atual = _normalizar_mac(_mac_do_ip(gateway))
            if not mac_atual:
                continue
            if mac_esperado and mac_atual != mac_esperado:
                print(f"\n[ARP] ALERTA: MAC do gateway mudou")
                print(f"      Gateway : {gateway}")
                print(f"      MAC antes: {mac_esperado}")
                print(f"      MAC agora: {mac_atual}")
                _registrar_alerta(gateway, mac_esperado, mac_atual)
                if callback:
                    callback(gateway, mac_esperado, mac_atual)
                mac_esperado = mac_atual
            for ip, mac_antigo in list(historico.items()):
                if ip == gateway:
                    continue
                mac_novo = _normalizar_mac(_mac_do_ip(ip))
                if mac_novo and mac_antigo and mac_novo != mac_antigo:
                    print(f"\n[ARP] ALERTA: MAC de {ip} mudou")
                    _registrar_alerta(ip, mac_antigo, mac_novo)
                    if callback:
                        callback(ip, mac_antigo, mac_novo)
                    historico[ip] = mac_novo
        except KeyboardInterrupt:
            print("\n[ARP] Encerrando.")
            break
        except Exception as e:
            print(f"[ARP] Erro: {e}")
            time.sleep(intervalo)

if __name__ == "__main__":
    monitorar()

