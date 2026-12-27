# =============================================================
# CyberMonitor - Modulo: router_auditor.py
# Auditoria defensiva do roteador (sem login, sem exploracao)
#
# Adaptado para Windows e Linux/WSL:
#   - Gateway: ipconfig (Windows) ou ip route (Linux/WSL)
#   - Sem dependencia do wifi_audit (encoding cp850)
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


# -------------------------------------------------------------
# Utilitarios
# -------------------------------------------------------------

def timestamp_arquivo():
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def calcular_sha256(caminho_arquivo):
    sha = hashlib.sha256()
    with open(caminho_arquivo, "rb") as f:
        for bloco in iter(lambda: f.read(4096), b""):
            sha.update(bloco)
    return sha.hexdigest()


def pasta_reports_padrao():
    return os.path.join(_RAIZ, "reports")


def normalizar(texto):
    import unicodedata
    texto = unicodedata.normalize("NFD", str(texto))
    return "".join(
        c for c in texto
        if unicodedata.category(c) != "Mn"
    ).lower()


def executar_comando(cmd, timeout=15):
    """Executa comando de shell. Encoding adaptado ao SO."""
    enc = "cp850" if platform.system() == "Windows" else "utf-8"
    try:
        resultado = subprocess.run(
            cmd, capture_output=True, text=True,
            encoding=enc, errors="replace",
            timeout=timeout, shell=True, check=False,
        )
        return resultado.stdout + (("\n" + resultado.stderr) if resultado.stderr else "")
    except subprocess.TimeoutExpired:
        return ""
    except Exception:
        return ""


# -------------------------------------------------------------
# 1) Descobrir o gateway padrao (Windows e Linux/WSL)
# -------------------------------------------------------------

def descobrir_gateway():
    """
    Descobre o gateway padrao.
      - Windows: ipconfig (procura 'Gateway Padrao' ou 'Default Gateway')
      - Linux/WSL: ip route (procura 'default via')
    Retorna string tipo '192.168.1.1' ou None.
    """
    if platform.system() == "Windows":
        saida = executar_comando("ipconfig")
        linhas = saida.splitlines()
        for linha in linhas:
            baixa = normalizar(linha)
            if "gateway" in baixa and (":" in linha):
                valor = linha.split(":", 1)[1].strip()
                if valor and valor.count(".") == 3:
                    return valor
        # Fallback: route print
        rota = executar_comando("route print -4")
        for linha in rota.splitlines():
            if "0.0.0.0" in linha:
                partes = linha.split()
                if len(partes) >= 3 and partes[2].count(".") == 3:
                    return partes[2]
        return None
    else:
        # Linux / WSL
        saida = executar_comando("ip route | awk '/default/ {print $3}'")
        saida = saida.strip()
        if saida and saida.count(".") == 3:
            return saida
        # Fallback: /proc/net/route
        try:
            with open("/proc/net/route", "r") as f:
                for linha in f.readlines()[1:]:
                    partes = linha.split()
                    if len(partes) >= 3 and partes[1] == "00000000":
                        # gateway em hex invertido
                        gw_hex = partes[2]
                        gw = ".".join(
                            str(int(gw_hex[i:i+2], 16))
                            for i in (6, 4, 2, 0)
                        )
                        return gw
        except Exception:
            pass
        return None


# -------------------------------------------------------------
# 2) Testar portas comuns no roteador
# -------------------------------------------------------------

PORTAS_COMUNS = [
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (8080, "HTTP-alt"),
]


def testar_porta(ip, porta, timeout=2.0):
    try:
        with socket.create_connection((ip, porta), timeout=timeout):
            return True
    except Exception:
        return False


def classificar_porta(porta):
    if porta == 23:
        return "ALTO"
    if porta == 21:
        return "ALTO"
    if porta == 80:
        return "MEDIO"
    if porta == 443:
        return "INFO"
    if porta == 22:
        return "INFO"
    return "INFO"


def auditar_roteador(gateway, autorizacao=None):
    """Testa portas comuns no gateway e classifica."""
    print(f"\n[*] Auditando roteador: {gateway}")
    achados = []
    for porta, servico in PORTAS_COMUNS:
        aberta = testar_porta(gateway, porta)
        if aberta:
            risco = classificar_porta(porta)
            achados.append({
                "porta": porta,
                "servico": servico,
                "risco": risco,
            })
            print(f"    [+] Porta {porta} ({servico}): ABERTA — risco {risco}")
    if not achados:
        print("    [i] Nenhuma porta comum aberta.")
    return achados


# -------------------------------------------------------------
# 3) Relatorio
# -------------------------------------------------------------

def gerar_relatorio_json(resultado, pasta):
    nome = f"ROUTER-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"ROUTER-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - AUDITORIA DE ROTEADOR")
    L.append("=" * 60)
    L.append(f"{'Gateway':<18}: {resultado['gateway']}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append(f"{'Data':<18}: {resultado['data_hora']}")
    L.append("")
    L.append("-" * 60)
    L.append("PORTAS ABERTAS")
    L.append("-" * 60)
    if resultado["achados"]:
        for a in resultado["achados"]:
            L.append(f"  [{a['porta']:>5}] {a['servico']:<10} risco={a['risco']}")
    else:
        L.append("  Nenhuma porta comum aberta.")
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


# -------------------------------------------------------------
# 4) Principal
# -------------------------------------------------------------

def executar(autorizacao=None, gateway=None):
    if not autorizacao or len(autorizacao.strip()) < 3:
        return {"erro": "Autorizacao obrigatoria. Use --autorizado \"motivo\""}

    texto_aut = autorizacao.strip()

    if not gateway:
        gateway = descobrir_gateway()
        if not gateway:
            return {"erro": "Nao foi possivel descobrir o gateway padrao. Use --gateway 192.168.1.1"}

    print("=" * 60)
    print("CYBERMONITOR - router_auditor")
    print("=" * 60)

    achados = auditar_roteador(gateway, texto_aut)

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "gateway": gateway,
        "autorizacao": texto_aut,
        "achados": achados,
    }

    pasta = pasta_reports_padrao()
    os.makedirs(pasta, exist_ok=True)
    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta)
    caminho_txt = gerar_relatorio_txt(resultado, pasta, hash_json)

    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
    }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="CyberMonitor - router_auditor")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--gateway", dest="gateway", default=None,
                        help="IP do roteador (ex: 192.168.1.1)")
    args = parser.parse_args()

    resultado = executar(
        autorizacao=args.autorizacao,
        gateway=args.gateway,
    )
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