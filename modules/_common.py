# =============================================================
# CyberMonitor - Modulo: _common.py
# Infraestrutura compartilhada por todos os modulos.
# =============================================================

import os
import sys
import json
import hashlib
import platform
import socket
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

_PASTA_CONFIG = os.path.join(_RAIZ, "config")
_PASTA_LOGS = os.path.join(_RAIZ, "logs")
_PASTA_REPORTS = os.path.join(_RAIZ, "reports")

_CONFIG_PADRAO = {
    "versao": "0.1",
    "autor": "CyberMonitor",
    "organizacao": "LaboratorioCyber",
    "operador": "desconhecido",
    "modo": "domestico",
    "timeouts": {"comando_segundos": 15, "porta_segundos": 2.0},
    "escopo": {
        "portas_roteador": [80, 443, 22, 23, 21],
        "incluir_dispositivos_desconhecidos": True,
        "max_dispositivos_relatorio": 50,
    },
    "seguranca": {
        "exigir_autorizacao": False,
        "autorizacao_padrao": "",
        "redigir_macs_em_txt": False,
    },
    "relatorio": {"incluir_saida_bruta": False, "gerar_hash_sha256": True},
}


def carregar_config():
    caminho = os.path.join(_PASTA_CONFIG, "cybermonitor.json")
    if not os.path.isfile(caminho):
        return dict(_CONFIG_PADRAO)
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        final = dict(_CONFIG_PADRAO)
        for k, v in cfg.items():
            if isinstance(v, dict) and isinstance(final.get(k), dict):
                final[k] = {**final[k], **v}
            else:
                final[k] = v
        return final
    except Exception:
        return dict(_CONFIG_PADRAO)


CONFIG = carregar_config()


def pasta_reports():
    os.makedirs(_PASTA_REPORTS, exist_ok=True)
    return _PASTA_REPORTS


def pasta_logs():
    os.makedirs(_PASTA_LOGS, exist_ok=True)
    return _PASTA_LOGS


def timestamp_arquivo():
    return datetime.now().strftime("%Y-%m-%d_%H-%M-%S")


def calcular_sha256(caminho_arquivo):
    sha = hashlib.sha256()
    with open(caminho_arquivo, "rb") as f:
        for bloco in iter(lambda: f.read(4096), b""):
            sha.update(bloco)
    return sha.hexdigest()


def metadados_host():
    return {
        "host": socket.gethostname(),
        "sistema": platform.platform(),
        "operador": CONFIG.get("operador", "desconhecido"),
        "organizacao": CONFIG.get("organizacao", ""),
        "versao_ferramenta": CONFIG.get("versao", "0.1"),
    }


def registrar_auditoria(modulo, acao, detalhes=None, autorizacao=None):
    pasta_logs()
    caminho = os.path.join(_PASTA_LOGS, "audit.log")
    entrada = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "modulo": modulo,
        "acao": acao,
        "host": socket.gethostname(),
        "operador": CONFIG.get("operador", "desconhecido"),
        "autorizacao": autorizacao or CONFIG.get("seguranca", {}).get("autorizacao_padrao", ""),
        "detalhes": detalhes or {},
    }
    with open(caminho, "a", encoding="utf-8") as f:
        f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
    return entrada


def validar_autorizacao(autorizacao_fornecida):
    seg = CONFIG.get("seguranca", {})
    if not seg.get("exigir_autorizacao", False):
        return True, seg.get("autorizacao_padrao") or "modo domestico"

    if autorizacao_fornecida and len(autorizacao_fornecida.strip()) >= 3:
        return True, autorizacao_fornecida.strip()

    return False, (
        "Autorizacao obrigatoria. Use --autorizado \"motivo/nome do responsavel\". "
        "Exemplo: --autorizado \"Rede propria, casa\""
    )


def imprimir_resumo(titulo, resumo, arquivos=None):
    print()
    print(f"Resumo - {titulo}:")
    for nivel, qtd in resumo.items():
        print(f"  {nivel:<12}: {qtd}")
    if arquivos:
        print("\nRelatorios gerados:")
        for k, v in arquivos.items():
            print(f"  {k:<7}: {v}")