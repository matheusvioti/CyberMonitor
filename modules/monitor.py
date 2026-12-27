# =============================================================
# CyberMonitor - Modulo: monitor.py
# v3 - arquitetura final. Geracao de arquivos no __main__.
# v4 - adiciona flag --relatorio que chama reporter.py no final.
# =============================================================

import os
import sys
import json
import time
import glob
import argparse
import subprocess
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import (
    CONFIG, timestamp_arquivo, calcular_sha256,
    metadados_host, pasta_reports, registrar_auditoria,
    validar_autorizacao,
)

MODULOS = [
    {"nome": "device_scanner",    "modulo": "modules.device_scanner",    "prefixo_json": "DEVICES-",      "obrigatorio": True},
    {"nome": "os_fingerprint",    "modulo": "modules.os_fingerprint",    "prefixo_json": "OSFINGERPRINT-", "obrigatorio": False},
    {"nome": "inventory_diff",    "modulo": "modules.inventory_diff",    "prefixo_json": "DIFF-",          "obrigatorio": False},
    {"nome": "security_analyzer", "modulo": "modules.security_analyzer", "prefixo_json": "SECURITY-",      "obrigatorio": False},
    {"nome": "router_auditor",    "modulo": "modules.router_auditor",    "prefixo_json": "ROUTER-",        "obrigatorio": False},
]


def _snapshot_reports(pasta):
    return set(glob.glob(os.path.join(pasta, "*")))


def _arquivos_novos(antes, depois):
    return sorted(depois - antes)


def _achar_json_novo(novos, prefixo):
    for caminho in novos:
        base = os.path.basename(caminho)
        if base.startswith(prefixo) and base.endswith(".json"):
            return caminho
    return None


def _ler_json(caminho):
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _rodar_modulo(modulo_info, autorizacao):
    cmd = [sys.executable, "-m", modulo_info["modulo"], "--autorizado", autorizacao]
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)
        dur = round(time.time() - t0, 2)
        return {"exit_code": proc.returncode, "stdout": proc.stdout,
                "stderr": proc.stderr, "duracao_segundos": dur}
    except subprocess.TimeoutExpired:
        return {"exit_code": -1, "stdout": "", "stderr": "timeout apos 120s",
                "duracao_segundos": round(time.time() - t0, 2)}
    except Exception as e:
        return {"exit_code": -2, "stdout": "", "stderr": f"erro: {e}",
                "duracao_segundos": round(time.time() - t0, 2)}


def _consolidar_resumos(resultados_modulos):
    agregado = {
        "modulos_executados": 0,
        "modulos_com_falha": 0,
        "por_modulo": {},
        "totais": {"CRITICO": 0, "ATENCAO": 0, "BOM": 0, "INFO": 0, "DESCONHECIDO": 0},
    }
    for nome, info in resultados_modulos.items():
        agregado["modulos_executados"] += 1
        if info["exit_code"] != 0:
            agregado["modulos_com_falha"] += 1
            agregado["por_modulo"][nome] = {"status": "erro", "detalhes": info}
            continue
        json_data = info.get("json_conteudo")
        if not json_data:
            agregado["por_modulo"][nome] = {"status": "sem_json"}
            continue
        resumo = (json_data.get("resumo")
                  or json_data.get("contagem_por_papel")
                  or json_data.get("contagem_por_so")
                  or {})
        for nivel, qtd in resumo.items():
            if nivel in agregado["totais"]:
                agregado["totais"][nivel] += qtd
        agregado["por_modulo"][nome] = {"status": "ok", "resumo": resumo}
    return agregado


def executar_monitor(autorizacao=None):
    """
    Executa todos os modulos e devolve o dict de resultado.
    NAO gera arquivos. Quem gera e o __main__.
    """
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    pasta = pasta_reports()
    antes = _snapshot_reports(pasta)

    execucao = {}
    t_inicio = time.time()

    for mod in MODULOS:
        nome = mod["nome"]
        info = _rodar_modulo(mod, texto_aut)
        execucao[nome] = info
        if info["exit_code"] != 0 and mod["obrigatorio"]:
            return {"erro": f"Modulo obrigatorio '{nome}' falhou: {info['stderr'][:200]}"}

    duracao_total = round(time.time() - t_inicio, 2)
    depois = _snapshot_reports(pasta)
    novos = _arquivos_novos(antes, depois)

    arquivos_por_modulo = {}
    for mod in MODULOS:
        nome = mod["nome"]
        caminho_json = _achar_json_novo(novos, mod["prefixo_json"])
        arquivos_por_modulo[nome] = caminho_json
        if caminho_json:
            execucao[nome]["json_conteudo"] = _ler_json(caminho_json)

    consolidado = _consolidar_resumos(execucao)

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "duracao_total_segundos": duracao_total,
        "execucao": execucao,
        "consolidado": consolidado,
        "arquivos_gerados": arquivos_por_modulo,
        "novos_arquivos": [os.path.basename(p) for p in novos],
    }

    registrar_auditoria(
        "monitor", "execucao",
        detalhes={"modulos": list(execucao.keys()),
                  "com_falha": consolidado["modulos_com_falha"],
                  "duracao_s": duracao_total},
        autorizacao=texto_aut,
    )

    return resultado


def salvar_relatorio_json(resultado, pasta):
    nome = f"MONITOR-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def salvar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"MONITOR-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - RELATORIO CONSOLIDADO")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append(f"{'Duracao total':<18}: {resultado['duracao_total_segundos']}s")
    L.append("")
    L.append("-" * 60)
    L.append("MODULOS EXECUTADOS")
    L.append("-" * 60)
    for nome, info in resultado["execucao"].items():
        status = "OK" if info["exit_code"] == 0 else f"FALHA ({info['exit_code']})"
        L.append(f"  {nome:<20} {status:<12} {info['duracao_segundos']}s")
        if info["exit_code"] != 0 and info.get("stderr"):
            L.append(f"      stderr: {info['stderr'].strip().splitlines()[0][:100]}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO CONSOLIDADO")
    L.append("-" * 60)
    for nivel, qtd in resultado["consolidado"]["totais"].items():
        L.append(f"  {nivel:<12}: {qtd}")
    L.append("")
    L.append(f"  Modulos com sucesso: {resultado['consolidado']['modulos_executados'] - resultado['consolidado']['modulos_com_falha']}")
    L.append(f"  Modulos com falha  : {resultado['consolidado']['modulos_com_falha']}")
    L.append("")
    L.append("-" * 60)
    L.append("ARQUIVOS GERADOS NESTA EXECUCAO")
    L.append("-" * 60)
    for nome, caminho_mod in resultado["arquivos_gerados"].items():
        L.append(f"  {nome:<20}: {os.path.basename(caminho_mod) if caminho_mod else '(nenhum)'}")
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - monitor")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--relatorio", action="store_true",
                        help="Ao final, chamar reporter.py para gerar relatorio consolidado")
    args = parser.parse_args()

    print("=" * 60)
    print("CYBERMONITOR - monitor (Nivel 2) v4")
    print("=" * 60)

    resultado = executar_monitor(autorizacao=args.autorizacao)
    if resultado.get("erro"):
        print(f"\nERRO: {resultado['erro']}")
        sys.exit(1)

    r = resultado
    print(f"\nDuracao total : {r['duracao_total_segundos']}s")
    print(f"Autorizacao   : {r['autorizacao']}")
    print("\nModulos:")
    for nome, info in r["execucao"].items():
        status = "OK" if info["exit_code"] == 0 else f"FALHA({info['exit_code']})"
        print(f"  {nome:<20} {status:<10} {info['duracao_segundos']}s")

    print("\nResumo consolidado:")
    for nivel, qtd in r["consolidado"]["totais"].items():
        print(f"  {nivel:<12}: {qtd}")

    pasta = pasta_reports()
    caminho_json, hash_json = salvar_relatorio_json(r, pasta)
    caminho_txt = salvar_relatorio_txt(r, pasta, hash_json)

    print("\nRelatorios gerados:")
    print(f"  JSON    : {caminho_json}")
    print(f"  TXT     : {caminho_txt}")
    print(f"  SHA-256 : {hash_json}")

    if args.relatorio:
        print("\n" + "-" * 60)
        print("Chamando reporter.py para gerar relatorio consolidado...")
        print("-" * 60)
        cmd = [sys.executable, "-m", "modules.reporter",
               "--autorizado", r["autorizacao"]]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=120)
            if proc.returncode == 0:
                print(proc.stdout)
                print("Relatorio consolidado gerado com sucesso.")
            else:
                print("Falha ao gerar relatorio consolidado:")
                print(proc.stderr[:500])
                sys.exit(2)
        except Exception as e:
            print(f"Erro ao chamar reporter: {e}")
            sys.exit(2)