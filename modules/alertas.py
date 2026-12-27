# =============================================================
# CyberMonitor - Modulo: alertas.py
# v2 - normaliza MAC antes de comparar (corrige falso positivo)
# =============================================================

import os
import sys
import json
import glob
import argparse
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import (
    CONFIG, timestamp_arquivo, calcular_sha256,
    metadados_host, pasta_reports, registrar_auditoria,
    validar_autorizacao,
)


# -------------------------------------------------------------
# 1) Leitura do historico
# -------------------------------------------------------------

def _listar(pasta, prefixo):
    padrao = os.path.join(pasta, f"{prefixo}*.json")
    return sorted(glob.glob(padrao))


def _ler(caminho):
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _mais_antigo_e_mais_novo(pasta, prefixo):
    arquivos = _listar(pasta, prefixo)
    if not arquivos:
        return None, None, 0
    if len(arquivos) == 1:
        return arquivos[0], arquivos[0], 1
    return arquivos[0], arquivos[-1], len(arquivos)


# -------------------------------------------------------------
# 2) Extratores
# -------------------------------------------------------------

def _normalizar_mac(mac):
    """Normaliza MAC para comparacao: minusculo, com dois-pontos."""
    if not mac:
        return mac
    return mac.lower().replace("-", ":")


def _extrair_gateway_mac(json_data):
    gateway = json_data.get("gateway")
    mac = None
    for d in json_data.get("dispositivos", []):
        if d.get("ip") == gateway:
            mac = d.get("mac")
            break
    return gateway, mac


def _extrair_firewall_perfis(json_data):
    out = {}
    perfis = (json_data.get("firewall") or {}).get("perfis") or {}
    for nome, dados in perfis.items():
        out[nome] = dados.get("estado", "")
    return out


def _extrair_wifi(json_data):
    w = json_data.get("wifi") or {}
    return {
        "ssid": w.get("ssid"),
        "autenticacao": w.get("autenticacao"),
        "criptografia": w.get("criptografia"),
    }


def _extrair_portas(json_data):
    out = {}
    for k, v in (json_data.get("portas") or {}).items():
        try:
            out[int(k)] = bool(v)
        except (ValueError, TypeError):
            continue
    return out


# -------------------------------------------------------------
# 3) Comparadores
# -------------------------------------------------------------

def _comparar_devices(pasta):
    alertas = []
    antigo, novo, n = _mais_antigo_e_mais_novo(pasta, "DEVICES-")
    if not antigo or not novo or antigo == novo:
        return alertas, {"dispositivos": n, "comparavel": False}

    j_ant = _ler(antigo)
    j_nov = _ler(novo)
    if not j_ant or not j_nov:
        return alertas, {"dispositivos": n, "comparavel": False}

    gw_a, mac_a = _extrair_gateway_mac(j_ant)
    gw_n, mac_n = _extrair_gateway_mac(j_nov)

    mac_a_norm = _normalizar_mac(mac_a)
    mac_n_norm = _normalizar_mac(mac_n)

    if mac_a_norm and mac_n_norm and mac_a_norm != mac_n_norm:
        alertas.append({
            "regra": "mac_gateway_mudou",
            "nivel": "CRITICO",
            "item": "MAC do gateway",
            "valor_antigo": mac_a,
            "valor_novo": mac_n,
            "detalhe": "MAC do roteador mudou entre execucoes. Possivel ARP spoofing ou troca.",
        })

    if gw_a and not mac_n:
        alertas.append({
            "regra": "gateway_sumiu",
            "nivel": "CRITICO",
            "item": "Gateway ausente",
            "valor_antigo": gw_a,
            "valor_novo": None,
            "detalhe": "Gateway nao aparece mais no ARP. Possivel queda ou ataque.",
        })

    return alertas, {"dispositivos": n, "comparavel": True,
                     "antigo": os.path.basename(antigo), "novo": os.path.basename(novo)}


def _comparar_firewall(pasta):
    alertas = []
    antigo, novo, n = _mais_antigo_e_mais_novo(pasta, "SECURITY-")
    if not antigo or not novo or antigo == novo:
        return alertas, {"security": n, "comparavel": False}

    j_ant = _ler(antigo)
    j_nov = _ler(novo)
    if not j_ant or not j_nov:
        return alertas, {"security": n, "comparavel": False}

    fw_a = _extrair_firewall_perfis(j_ant)
    fw_n = _extrair_firewall_perfis(j_nov)

    for perfil, estado_a in fw_a.items():
        estado_n = fw_n.get(perfil, "")
        if ("ativ" in estado_a.lower() or "ligad" in estado_a.lower()):
            if ("desativ" in estado_n.lower() or "deslig" in estado_n.lower()):
                alertas.append({
                    "regra": "firewall_desligou",
                    "nivel": "CRITICO",
                    "item": f"Firewall perfil {perfil}",
                    "valor_antigo": estado_a,
                    "valor_novo": estado_n,
                    "detalhe": "Firewall do Windows foi desligado. PC exposto.",
                })

    w_a = _extrair_wifi(j_ant)
    w_n = _extrair_wifi(j_nov)
    aut_a = (w_a.get("autenticacao") or "").lower()
    aut_n = (w_n.get("autenticacao") or "").lower()
    if aut_a and aut_n and aut_a != aut_n:
        alertas.append({
            "regra": "wifi_auth_mudou",
            "nivel": "ATENCAO",
            "item": "Autenticacao Wi-Fi",
            "valor_antigo": w_a["autenticacao"],
            "valor_novo": w_n["autenticacao"],
            "detalhe": "Tipo de autenticacao Wi-Fi mudou. Verifique se foi intencional.",
        })

    return alertas, {"security": n, "comparavel": True,
                     "antigo": os.path.basename(antigo), "novo": os.path.basename(novo)}


def _comparar_router(pasta):
    alertas = []
    antigo, novo, n = _mais_antigo_e_mais_novo(pasta, "ROUTER-")
    if not antigo or not novo or antigo == novo:
        return alertas, {"router": n, "comparavel": False}

    j_ant = _ler(antigo)
    j_nov = _ler(novo)
    if not j_ant or not j_nov:
        return alertas, {"router": n, "comparavel": False}

    p_a = _extrair_portas(j_ant)
    p_n = _extrair_portas(j_nov)

    for porta, aberta_n in p_n.items():
        if not aberta_n:
            continue
        estava_fechada = p_a.get(porta, False) is False
        if not estava_fechada:
            continue

        if porta in (21, 23):
            alertas.append({
                "regra": f"porta_{porta}_abriu",
                "nivel": "CRITICO",
                "item": f"Porta {porta} abriu",
                "valor_antigo": False,
                "valor_novo": True,
                "detalhe": f"Porta {porta} estava fechada e abriu. Servico inseguro exposto.",
            })
        elif porta == 22:
            alertas.append({
                "regra": "porta_22_abriu",
                "nivel": "ATENCAO",
                "item": "Porta 22 abriu",
                "valor_antigo": False,
                "valor_novo": True,
                "detalhe": "SSH abriu. Verifique se foi intencional.",
            })

    return alertas, {"router": n, "comparavel": True,
                     "antigo": os.path.basename(antigo), "novo": os.path.basename(novo)}


# -------------------------------------------------------------
# 4) Relatorio
# -------------------------------------------------------------

def _resumo(alertas):
    contagem = {"CRITICO": 0, "ATENCAO": 0, "INFO": 0, "BOM": 0}
    for a in alertas:
        n = a.get("nivel", "INFO")
        contagem[n] = contagem.get(n, 0) + 1
    return contagem


def gerar_relatorio_json(resultado, pasta):
    nome = f"ALERTAS-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"ALERTAS-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - RELATORIO DE ALERTAS")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO")
    L.append("-" * 60)
    for nivel, qtd in resultado["resumo"].items():
        L.append(f"  {nivel:<10}: {qtd}")
    L.append("")
    L.append("-" * 60)
    L.append("ALERTAS")
    L.append("-" * 60)
    if not resultado["alertas"]:
        L.append("  (nenhum alerta disparado)")
    for a in resultado["alertas"]:
        L.append(f"[{a['nivel']}] {a['item']}")
        L.append(f"    Regra    : {a['regra']}")
        L.append(f"    Antes    : {a['valor_antigo']}")
        L.append(f"    Depois   : {a['valor_novo']}")
        L.append(f"    Detalhe  : {a['detalhe']}")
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
# 5) Principal
# -------------------------------------------------------------

def executar_alertas(autorizacao=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    pasta = pasta_reports()

    alertas_dev, meta_dev = _comparar_devices(pasta)
    alertas_fw, meta_fw = _comparar_firewall(pasta)
    alertas_rt, meta_rt = _comparar_router(pasta)

    alertas = alertas_dev + alertas_fw + alertas_rt
    resumo = _resumo(alertas)

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "alertas": alertas,
        "resumo": resumo,
        "meta_comparacoes": {
            "devices": meta_dev,
            "security": meta_fw,
            "router": meta_rt,
        },
    }

    registrar_auditoria(
        "alertas", "execucao",
        detalhes={"total_alertas": len(alertas),
                  "criticos": resumo.get("CRITICO", 0),
                  "atencao": resumo.get("ATENCAO", 0)},
        autorizacao=texto_aut,
    )

    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta)
    caminho_txt = gerar_relatorio_txt(resultado, pasta, hash_json)

    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
        "exit_code": 1 if resumo.get("CRITICO", 0) > 0 else 0,
    }


# -------------------------------------------------------------
# 6) CLI
# -------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - alertas")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    args = parser.parse_args()

    print("=" * 60)
    print("CYBERMONITOR - alertas")
    print("=" * 60)

    saida = executar_alertas(autorizacao=args.autorizacao)
    if saida.get("erro"):
        print(f"\nERRO: {saida['erro']}")
        sys.exit(1)

    r = saida["resultado"]
    print(f"\nAutorizacao : {r['autorizacao']}")
    print(f"Data        : {r['data_hora']}")
    print("\nResumo:")
    for nivel, qtd in r["resumo"].items():
        print(f"  {nivel:<10}: {qtd}")
    print("\nAlertas:")
    if not r["alertas"]:
        print("  (nenhum)")
    for a in r["alertas"]:
        print(f"  [{a['nivel']}] {a['item']}")
        print(f"     {a['detalhe']}")

    print("\nRelatorios gerados:")
    print(f"  JSON    : {saida['arquivo_json']}")
    print(f"  TXT     : {saida['arquivo_txt']}")
    print(f"  SHA-256 : {saida['sha256_json']}")

    if saida["exit_code"] == 1:
        print("\nATENCAO: houve alerta CRITICO.")
        sys.exit(1)