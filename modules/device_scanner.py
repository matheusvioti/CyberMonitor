# =============================================================
# CyberMonitor - device_scanner2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import re
import platform
import subprocess
import argparse
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import (
    CONFIG, timestamp_arquivo, calcular_sha256,
    metadados_host, pasta_reports, registrar_auditoria,
    validar_autorizacao, imprimir_resumo,
)

def normalizar(texto):
    import unicodedata
    texto = unicodedata.normalize("NFD", str(texto))
    return "".join(c for c in texto if unicodedata.category(c) != "Mn").lower()

def executar_comando(cmd, timeout=15):
    enc = "cp850" if platform.system() == "Windows" else "utf-8"
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
            encoding=enc, errors="replace", timeout=timeout,
            shell=True, check=False)
        return r.stdout + (("\n" + r.stderr) if r.stderr else "")
    except Exception:
        return ""

_RE_ARP_WIN = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F\-]{17})\s+(\S+)", re.MULTILINE)
_RE_ARP_LINUX = re.compile(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)", re.MULTILINE)

_ESTADOS = {
    0: "Unknown", 1: "Unreachable", 2: "Incomplete", 3: "Probe",
    4: "Delay", 5: "Reachable", 6: "Stale", 7: "Permanent",
}

def ler_arp():
    if platform.system() == "Windows":
        saida = executar_comando("arp -a")
        regex = _RE_ARP_WIN
    else:
        saida = executar_comando("ip neigh show")
        regex = _RE_ARP_LINUX
    dispositivos = []
    for m in regex.finditer(saida):
        ip, mac, tipo = m.group(1), m.group(2).lower().replace("-", ":"), m.group(3)
        dispositivos.append({"ip": ip, "mac": mac, "tipo": tipo})
    return dispositivos

def ler_netneighbor():
    if platform.system() != "Windows":
        return ler_arp()
    cmd = (
        "powershell -NoProfile -Command "
        "\"Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.State -ne 1 -and $_.LinkLayerAddress } | "
        "Select-Object IPAddress, LinkLayerAddress, State | ConvertTo-Json -Compress\""
    )
    saida = executar_comando(cmd)
    if not saida or not saida.strip().startswith("["):
        return []
    try:
        bruto = json.loads(saida)
    except json.JSONDecodeError:
        return []
    if isinstance(bruto, dict):
        bruto = [bruto]
    dispositivos = []
    for d in bruto:
        dispositivos.append({
            "ip": d.get("IPAddress", ""),
            "mac": (d.get("LinkLayerAddress") or "").lower().replace("-", ":"),
            "tipo": _traduzir_estado(d.get("State")),
        })
    return dispositivos

def _traduzir_estado(v):
    if isinstance(v, int):
        return _ESTADOS.get(v, str(v))
    return str(v) if v is not None else "?"

MAC_BROADCAST = "ff:ff:ff:ff:ff:ff"
MAC_ZERADO = "00:00:00:00:00:00"

def mac_eh_aleatorio(mac):
    if not mac or mac == MAC_BROADCAST or mac == MAC_ZERADO:
        return False
    try:
        primeiro = int(mac.split(":")[0], 16)
        return bool(primeiro & 0b10)
    except Exception:
        return False

def eh_multicast_ip(ip):
    if not ip or ip.count(".") != 3:
        return False
    try:
        o1 = int(ip.split(".")[0])
        return 224 <= o1 <= 239
    except ValueError:
        return False

def eh_broadcast_ip(ip):
    if not ip:
        return False
    return ip == "255.255.255.255" or ip.endswith(".255")

def _mesma_subrede(ip, gateway):
    if not ip or not gateway:
        return False
    a = ip.split(".")
    b = gateway.split(".")
    if len(a) != 4 or len(b) != 4:
        return False
    return a[0] == b[0] and a[1] == b[1] and a[2] == b[2]

def descobrir_gateway():
    if platform.system() == "Windows":
        saida = executar_comando("ipconfig")
        for linha in saida.splitlines():
            baixa = normalizar(linha)
            if "gateway" in baixa and ":" in linha:
                valor = linha.split(":", 1)[1].strip()
                if valor.count(".") == 3:
                    return valor
        rota = executar_comando("route print -4")
        for linha in rota.splitlines():
            if "0.0.0.0" in linha:
                for p in linha.split():
                    if p.count(".") == 3 and p not in ("0.0.0.0", "255.255.255.255"):
                        return p
        return None
    else:
        saida = executar_comando("ip route | awk '/default/ {print $3}'")
        saida = saida.strip()
        if saida and saida.count(".") == 3:
            return saida
        return None

def descobrir_proprio_ip(gateway):
    if platform.system() == "Windows":
        saida = executar_comando("ipconfig")
        if not saida:
            return None
        blocos = re.split(r"\n(?=\S.*(?:adaptador|adapter))", saida, flags=re.IGNORECASE)
        primeiro_ip = None
        for bloco in blocos:
            ip = None
            gw = None
            for linha in bloco.splitlines():
                baixa = normalizar(linha)
                if "ipv4" in baixa and ":" in linha:
                    v = linha.split(":", 1)[1].strip()
                    if v.count(".") == 3 and v != "127.0.0.1":
                        ip = v
                if "gateway" in baixa and ":" in linha:
                    v = linha.split(":", 1)[1].strip()
                    if v.count(".") == 3:
                        gw = v
            if ip and primeiro_ip is None:
                primeiro_ip = ip
            if gateway and gw == gateway and ip:
                return ip
        return primeiro_ip
    else:
        saida = executar_comando("ip -4 addr show | grep -E 'inet ' | awk '{print $2}' | cut -d/ -f1 | grep -v 127.0.0.1 | head -1")
        saida = saida.strip()
        if saida and saida.count(".") == 3:
            return saida
        return None

def classificar_dispositivo(d, proprio_ip, gateway):
    ip = d["ip"]
    if ip == gateway:
        return "roteador"
    if ip == proprio_ip:
        return "este_pc"
    if eh_broadcast_ip(ip):
        return "broadcast"
    if eh_multicast_ip(ip):
        return "multicast"
    if mac_eh_aleatorio(d["mac"]):
        return "mac_aleatorio"
    return "desconhecido"

PAPEIS_IGNORADOS = {"multicast", "broadcast"}

def _filtrar_nao_dispositivos(dispositivos, gateway):
    out = []
    for d in dispositivos:
        if d["papel"] in PAPEIS_IGNORADOS:
            continue
        if d["mac"] == MAC_ZERADO:
            continue
        if gateway and not _mesma_subrede(d["ip"], gateway):
            continue
        out.append(d)
    return out

def _filtrar_dispositivos(dispositivos, cfg):
    escopo = cfg.get("escopo", {})
    if not escopo.get("incluir_dispositivos_desconhecidos", True):
        dispositivos = [d for d in dispositivos if d["papel"] != "desconhecido"]
    maximo = escopo.get("max_dispositivos_relatorio", 50)
    return dispositivos[:maximo]

def gerar_relatorio_json(resultado, pasta):
    nome = f"DEVICES-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)

def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"DEVICES-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    redigir = CONFIG.get("seguranca", {}).get("redigir_macs_em_txt", False)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - DISPOSITIVOS NA REDE")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append(f"{'Gateway':<18}: {resultado['gateway']}")
    L.append(f"{'Este PC':<18}: {resultado['proprio_ip']}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO")
    L.append("-" * 60)
    for papel, qtd in resultado["contagem_por_papel"].items():
        L.append(f"  {papel:<20}: {qtd}")
    L.append(f"  {'TOTAL':<20}: {len(resultado['dispositivos'])}")
    L.append("")
    L.append("-" * 60)
    L.append("DISPOSITIVOS")
    L.append("-" * 60)
    L.append(f"  {'IP':<16} {'PAPEL':<16} {'ESTADO':<12} {'MAC'}")
    for d in resultado["dispositivos"]:
        mac = "**:**:**:**:**:**" if redigir else d["mac"]
        L.append(f"  {d['ip']:<16} {d['papel']:<16} {str(d['tipo']):<12} {mac}")
    L.append("")
    L.append("-" * 60)
    L.append("INTEGRIDADE")
    L.append("-" * 60)
    L.append(f"  SHA-256 do JSON: {hash_json}")
    L.append("")
    L.append("Fim do relatorio.")
    with open(caminho, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return caminho

def executar_auditoria(autorizacao=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}
    dispositivos = ler_netneighbor() or ler_arp()
    gateway = descobrir_gateway()
    proprio_ip = descobrir_proprio_ip(gateway)
    for d in dispositivos:
        d["papel"] = classificar_dispositivo(d, proprio_ip, gateway)
    vistos = {}
    for d in dispositivos:
        vistos[d["ip"]] = d
    dispositivos = list(vistos.values())
    dispositivos.sort(key=lambda x: tuple(int(p) for p in x["ip"].split(".")))
    dispositivos = _filtrar_nao_dispositivos(dispositivos, gateway)
    dispositivos = _filtrar_dispositivos(dispositivos, CONFIG)
    contagem = {}
    for d in dispositivos:
        contagem[d["papel"]] = contagem.get(d["papel"], 0) + 1
    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "proprio_ip": proprio_ip,
        "gateway": gateway,
        "contagem_por_papel": contagem,
        "dispositivos": dispositivos,
    }
    registrar_auditoria(
        "device_scanner", "execucao",
        detalhes={"total": len(dispositivos), "gateway": gateway},
        autorizacao=texto_aut,
    )
    pasta = pasta_reports()
    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta)
    caminho_txt = gerar_relatorio_txt(resultado, pasta, hash_json)
    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
    }

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - device_scanner")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    args = parser.parse_args()
    print("=" * 60)
    print("CYBERMONITOR - device_scanner")
    print("=" * 60)
    saida = executar_auditoria(autorizacao=args.autorizacao)
    if saida.get("erro"):
        print(f"\nERRO: {saida['erro']}")
        sys.exit(1)
    r = saida["resultado"]
    print(f"\nGateway : {r['gateway']}")
    print(f"Este PC : {r['proprio_ip']}")
    print(f"Autoriz.: {r['autorizacao']}")
    print("\nDispositivos:")
    print(f"  {'IP':<16} {'PAPEL':<16} {'ESTADO':<12} {'MAC'}")
    for d in r["dispositivos"]:
        print(f"  {d['ip']:<16} {d['papel']:<16} {str(d['tipo']):<12} {d['mac']}")
    imprimir_resumo("dispositivos", r["contagem_por_papel"], {
        "JSON": saida["arquivo_json"],
        "TXT": saida["arquivo_txt"],
        "SHA-256": saida["sha256_json"],
    })

