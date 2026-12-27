# =============================================================
# CyberMonitor - router_auditor2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import socket
import platform
import hashlib
import subprocess
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

def timestamp_arquivo():
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def calcular_sha256(caminho):
    sha = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(4096), b""):
            sha.update(bloco)
    return sha.hexdigest()

def pasta_reports_padrao():
    return os.path.join(_RAIZ, "reports")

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


def descobrir_gateway():
    if platform.system() == "Windows":
        saida = executar_comando("ipconfig")
        for linha in saida.splitlines():
            baixa = normalizar(linha)
            if "gateway" in baixa and ":" in linha:
                valor = linha.split(":", 1)[1].strip()
                if valor and valor.count(".") == 3:
                    return valor
        return None
    else:
        saida = executar_comando("ip route | awk '/default/ {print $3}'")
        saida = saida.strip()
        if saida and saida.count(".") == 3:
            return saida
        return None

PORTAS_COMUNS = [("FTP", 21), ("SSH", 22), ("Telnet", 23), ("HTTP", 80), ("HTTPS", 443), ("HTTP-alt", 8080)]

def testar_porta(ip, porta, timeout=2.0):
    try:
        with socket.create_connection((ip, porta), timeout=timeout):
            return True
    except Exception:
        return False


def classificar_porta(porta):
    if porta in (21, 23):
        return "ALTO"
    if porta == 80:
        return "MEDIO"
    return "INFO"

def auditar_roteador(gateway, autorizacao=None):
    print(f"\n[*] Auditando roteador: {gateway}")
    achados = []
    for servico, porta in PORTAS_COMUNS:
        if testar_porta(gateway, porta):
            risco = classificar_porta(porta)
            achados.append({"porta": porta, "servico": servico, "risco": risco})
            print(f"    [+] Porta {porta} ({servico}): ABERTA - risco {risco}")
    if not achados:
        print("    [i] Nenhuma porta comum aberta.")
    return achados

def gerar_relatorio_json(resultado, pasta):
    nome = f"ROUTER-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"ROUTER-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = ["=" * 60, "CYBERMONITOR - AUDITORIA DE ROTEADOR", "=" * 60,
         f"Gateway        : {resultado['gateway']}",
         f"Autorizacao    : {resultado['autorizacao']}",
         f"Data           : {resultado['data_hora']}", "",
         "-" * 60, "PORTAS ABERTAS", "-" * 60]
    if resultado["achados"]:
        for a in resultado["achados"]:
            L.append(f"  [{a['porta']:>5}] {a['servico']:<10} risco={a['risco']}")
    else:
        L.append("  Nenhuma porta comum aberta.")
    L += ["", "-" * 60, "INTEGRIDADE", "-" * 60,
          f"  SHA-256 do JSON: {hash_json}", "", "Fim do relatorio."]
    with open(caminho, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return caminho

def executar(autorizacao=None, gateway=None):
    if not autorizacao or len(autorizacao.strip()) < 3:
        return {"erro": "Autorizacao obrigatoria"}
    texto_aut = autorizacao.strip()
    if not gateway:
        gateway = descobrir_gateway()
        if not gateway:
            return {"erro": "Gateway nao descoberto. Use --gateway 192.168.1.1"}
    print("=" * 60)
    print("CYBERMONITOR - router_auditor")
    print("=" * 60)
    achados = auditar_roteador(gateway, texto_aut)
    resultado = {"data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "gateway": gateway, "autorizacao": texto_aut, "achados": achados}
    pasta = pasta_reports_padrao()
    os.makedirs(pasta, exist_ok=True)
    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta)
    caminho_txt = gerar_relatorio_txt(resultado, pasta, hash_json)
    return {"resultado": resultado, "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt, "sha256_json": hash_json}

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CyberMonitor - router_auditor")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--gateway", dest="gateway", default=None)
    args = parser.parse_args()
    resultado = executar(autorizacao=args.autorizacao, gateway=args.gateway)
    if resultado.get("erro"):
        print(f"\nERRO: {resultado['erro']}")
        sys.exit(1)
    r = resultado["resultado"]
    print(f"\nGateway auditado: {r['gateway']}")
    print(f"Portas abertas: {len(r['achados'])}")
    print(f"\nRelatorios:")
    print(f"  JSON   : {resultado['arquivo_json']}")
    print(f"  TXT    : {resultado['arquivo_txt']}")
    print(f"  SHA-256: {resultado['sha256_json']}")

