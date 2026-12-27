# =============================================================
# CyberMonitor - Modulo: security_analyzer.py
# Auditoria defensiva de Wi-Fi + Firewall do Windows
#
# v2 - corrige rotulos PT-BR do netsh:
#   - Wi-Fi: "Codificacao" (nao "Criptografia")
#   - Firewall: "Perfil do Dominio/Perfil Particular/Perfil Publico"
#   - Estado "Ligado" tambem conta como ativo
# =============================================================

import os
import sys
import json
import platform
import socket
import hashlib
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from wifi_audit import normalizar, executar_comando, extrair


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


# -------------------------------------------------------------
# 1) Auditoria Wi-Fi
# -------------------------------------------------------------

def analisar_wifi():
    saida = executar_comando("netsh wlan show interfaces")

    # Tenta varios rotulos, na ordem em que costumam aparecer.
    # Em PT-BR o Windows varia entre "Codificacao" e "Criptografia".
    cripto = (
        extrair(saida, "Codificacao")
        or extrair(saida, "Criptografia")
        or extrair(saida, "Cipher")
        or extrair(saida, "Encryption")
    )

    dados = {
        "ssid":          extrair(saida, "SSID"),
        "autenticacao":  extrair(saida, "Autenticacao") or extrair(saida, "Authentication"),
        "criptografia":  cripto,
        "sinal":         extrair(saida, "Sinal") or extrair(saida, "Signal"),
        "saida_bruta":   saida,
    }

    if not saida or saida.strip().lower().startswith("erro"):
        dados["erro"] = "Nao foi possivel obter informacoes do Wi-Fi."

    return dados


# -------------------------------------------------------------
# 2) Auditoria do Firewall do Windows
# -------------------------------------------------------------

def analisar_firewall():
    saida = executar_comando("netsh advfirewall show allprofiles")
    dados = {"perfis": {}, "saida_bruta": saida}

    if not saida or saida.strip().lower().startswith("erro"):
        dados["erro"] = "Nao foi possivel obter informacoes do Firewall."
        return dados

    # Cobre as variacoes PT-BR e EN-US. Usamos prefixo, entao
    # "Perfil do Dominio Configuracoes" e "Perfil de Dominio" casam
    # ambos com "perfil do dominio" / "perfil de dominio".
    mapa = [
        ("perfil do dominio",  "Dominio"),
        ("perfil de dominio",  "Dominio"),
        ("domain profile",     "Dominio"),
        ("perfil particular",  "Particular"),
        ("private profile",    "Particular"),
        ("perfil publico",     "Publico"),
        ("public profile",     "Publico"),
    ]

    perfil_atual = None

    for linha in saida.splitlines():
        limpa = linha.strip()
        if not limpa:
            continue
        baixa = normalizar(limpa)

        # Inicio de bloco de perfil
        achou_perfil = False
        for prefixo, nome in mapa:
            if baixa.startswith(prefixo):
                perfil_atual = nome
                dados["perfis"].setdefault(perfil_atual, {})
                achou_perfil = True
                break

        if achou_perfil or not perfil_atual:
            continue

        # Dentro de um bloco: linhas tipo "Chave   Valor"
        # (sem dois-pontos obrigatorio). Separamos por espacos
        # multiplos para pegar chave e valor.
        if "  " in limpa:
            partes = limpa.split(None, 1)
            if len(partes) != 2:
                continue
            chave, valor = partes[0], partes[1].strip()
            chave_n = normalizar(chave)
            valor = valor.strip()

            if chave_n == "estado":
                dados["perfis"][perfil_atual]["estado"] = valor
            elif "poli" in chave_n and "firewall" in chave_n:
                dados["perfis"][perfil_atual]["politica"] = valor

    return dados


# -------------------------------------------------------------
# 3) Classificacao defensiva
# -------------------------------------------------------------

def classificar_wifi(w):
    achados = []
    aut = normalizar(w.get("autenticacao") or "")
    enc = normalizar(w.get("criptografia") or "")

    if not aut:
        achados.append({"item": "Autenticacao Wi-Fi", "valor": "Nao detectada",
                        "nivel": "DESCONHECIDO",
                        "observacao": "Nao foi possivel ler a autenticacao pelo Windows."})
    elif "wpa3" in aut:
        achados.append({"item": "Autenticacao Wi-Fi", "valor": w["autenticacao"],
                        "nivel": "BOM", "observacao": "WPA3 e o padrao mais recente."})
    elif "wpa2" in aut:
        achados.append({"item": "Autenticacao Wi-Fi", "valor": w["autenticacao"],
                        "nivel": "BOM",
                        "observacao": "WPA2 e aceitavel. WPA3 seria ideal se o roteador suportar."})
    elif "wpa" in aut:
        achados.append({"item": "Autenticacao Wi-Fi", "valor": w["autenticacao"],
                        "nivel": "ATENCAO", "observacao": "WPA (v1) e antigo."})
    elif "aberta" in aut or "open" in aut:
        achados.append({"item": "Autenticacao Wi-Fi", "valor": w["autenticacao"],
                        "nivel": "CRITICO", "observacao": "Rede aberta."})
    else:
        achados.append({"item": "Autenticacao Wi-Fi", "valor": w["autenticacao"],
                        "nivel": "INFO", "observacao": "Tipo nao reconhecido."})

    if not enc:
        achados.append({"item": "Criptografia Wi-Fi", "valor": "Nao detectada",
                        "nivel": "DESCONHECIDO",
                        "observacao": "Nao foi possivel ler a criptografia pelo Windows."})
    elif "ccmp" in enc or "aes" in enc or "gcmp" in enc:
        achados.append({"item": "Criptografia Wi-Fi", "valor": w["criptografia"],
                        "nivel": "BOM", "observacao": "AES/CCMP e o padrao seguro."})
    elif "tkip" in enc:
        achados.append({"item": "Criptografia Wi-Fi", "valor": w["criptografia"],
                        "nivel": "ATENCAO", "observacao": "TKIP e antigo."})
    elif "wep" in enc:
        achados.append({"item": "Criptografia Wi-Fi", "valor": w["criptografia"],
                        "nivel": "CRITICO", "observacao": "WEP e quebrado."})
    else:
        achados.append({"item": "Criptografia Wi-Fi", "valor": w["criptografia"],
                        "nivel": "INFO", "observacao": "Tipo nao reconhecido."})

    if w.get("sinal"):
        achados.append({"item": "Sinal Wi-Fi", "valor": w["sinal"],
                        "nivel": "INFO", "observacao": "Indicador de qualidade."})

    achados.append({"item": "WPS (Wi-Fi Protected Setup)",
                    "valor": "Nao verificavel via Windows",
                    "nivel": "DESCONHECIDO",
                    "observacao": ("O Windows nao expoe o estado do WPS. "
                                   "Verifique no painel do roteador (192.168.1.1) "
                                   "e prefira manter DESABILITADO.")})
    return achados


def classificar_firewall(fw):
    achados = []
    perfis = fw.get("perfis", {})
    if not perfis:
        achados.append({"item": "Firewall do Windows", "valor": "Nao lido",
                        "nivel": "DESCONHECIDO",
                        "observacao": "Nao foi possivel interpretar a saida do netsh."})
        return achados

    for nome, d in perfis.items():
        estado = normalizar(d.get("estado") or "")
        # "Ligado" (PT-BR), "Ativado", "On", "Enabled"
        ativo = any(t in estado for t in ("ativ", "ligad", "on", "enabled"))
        # "Desligado", "Desativado", "Off", "Disabled"
        inativo = any(t in estado for t in ("desativ", "deslig", "off", "disabled"))

        if ativo and not inativo:
            nivel = "BOM"
            obs = f"Firewall ativo no perfil {nome}."
        elif inativo:
            nivel = "CRITICO"
            obs = f"Firewall DESATIVADO no perfil {nome}. Reative."
        else:
            nivel = "DESCONHECIDO"
            obs = f"Estado do firewall no perfil {nome} nao reconhecido."

        achados.append({"item": f"Firewall - perfil {nome}",
                        "valor": d.get("estado", "?"),
                        "nivel": nivel, "observacao": obs})
    return achados


def resumo_por_nivel(achados):
    contagem = {"CRITICO": 0, "ATENCAO": 0, "BOM": 0,
                "INFO": 0, "DESCONHECIDO": 0}
    for a in achados:
        n = a.get("nivel", "DESCONHECIDO")
        contagem[n] = contagem.get(n, 0) + 1
    return contagem


# -------------------------------------------------------------
# 4) Relatorios
# -------------------------------------------------------------

def gerar_relatorio_json(resultado, pasta):
    nome = f"SECURITY-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"SECURITY-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - RELATORIO DE SEGURANCA")
    L.append("=" * 60)
    L.append(f"Data/Hora: {resultado['data_hora']}")
    L.append(f"Host     : {resultado['host']}")
    L.append(f"Sistema  : {resultado['sistema']}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO")
    L.append("-" * 60)
    for nivel, qtd in resultado["resumo"].items():
        L.append(f"  {nivel:<12}: {qtd}")
    L.append("")
    L.append("-" * 60)
    L.append("WI-FI")
    L.append("-" * 60)
    w = resultado["wifi"]
    L.append(f"  SSID         : {w.get('ssid')}")
    L.append(f"  Autenticacao : {w.get('autenticacao')}")
    L.append(f"  Criptografia : {w.get('criptografia')}")
    L.append(f"  Sinal        : {w.get('sinal')}")
    L.append("")
    L.append("-" * 60)
    L.append("FIREWALL DO WINDOWS")
    L.append("-" * 60)
    for perfil, d in resultado["firewall"].get("perfis", {}).items():
        L.append(f"  Perfil {perfil}:")
        for k, v in d.items():
            L.append(f"    {k}: {v}")
    L.append("")
    L.append("-" * 60)
    L.append("ACHADOS E CLASSIFICACAO")
    L.append("-" * 60)
    for a in resultado["achados"]:
        L.append(f"[{a['nivel']}] {a['item']}")
        L.append(f"    Valor      : {a['valor']}")
        L.append(f"    Observacao : {a['observacao']}")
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


def executar_auditoria(pasta_reports=None):
    if pasta_reports is None:
        pasta_reports = pasta_reports_padrao()
    os.makedirs(pasta_reports, exist_ok=True)

    wifi = analisar_wifi()
    firewall = analisar_firewall()

    achados = []
    achados.extend(classificar_wifi(wifi))
    achados.extend(classificar_firewall(firewall))

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "host": socket.gethostname(),
        "sistema": platform.platform(),
        "wifi": wifi,
        "firewall": firewall,
        "achados": achados,
        "resumo": resumo_por_nivel(achados),
    }

    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta_reports)
    caminho_txt = gerar_relatorio_txt(resultado, pasta_reports, hash_json)

    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
    }


if __name__ == "__main__":
    print("=" * 60)
    print("CYBERMONITOR - security_analyzer")
    print("=" * 60)
    saida = executar_auditoria()
    r = saida["resultado"]
    print(f"\nHost  : {r['host']}")
    print(f"SSID  : {r['wifi'].get('ssid')}")
    print(f"Auth  : {r['wifi'].get('autenticacao')}")
    print(f"Enc   : {r['wifi'].get('criptografia')}")
    print(f"Sinal : {r['wifi'].get('sinal')}")
    print("\nResumo dos achados:")
    for nivel, qtd in r["resumo"].items():
        print(f"  {nivel:<12}: {qtd}")
    print("\nRelatorios gerados:")
    print(f"  JSON   : {saida['arquivo_json']}")
    print(f"  TXT    : {saida['arquivo_txt']}")
    print(f"  SHA-256: {saida['sha256_json']}")