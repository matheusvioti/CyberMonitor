# =============================================================
# CyberMonitor - Modulo: web_scanner.py
# Scanner de vulnerabilidades web (OWASP Top 10 - basico).
# Testa: headers, cookies, arquivos expostos.
# =============================================================

import os
import sys
import json
import re
import argparse
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

try:
    import requests
except ImportError:
    print("Instale: pip install requests")
    sys.exit(1)

from modules._common import (
    timestamp_arquivo, calcular_sha256, metadados_host,
    pasta_reports, registrar_auditoria, validar_autorizacao,
)


# Headers de seguranca que devem estar presentes
HEADERS_SEGURANCA = {
    "Strict-Transport-Security": "HSTS (forca HTTPS)",
    "Content-Security-Policy": "CSP (previne XSS)",
    "X-Frame-Options": "Previne clickjacking",
    "X-Content-Type-Options": "Previne MIME sniffing",
    "Referrer-Policy": "Controla informacoes de referrer",
    "Permissions-Policy": "Controla permissoes do navegador",
}

# Arquivos/pastas que nao deveriam estar expostos
ARQUIVOS_EXPOSTOS = [
    "/.git/config",
    "/.env",
    "/admin",
    "/backup",
    "/config.php",
    "/phpinfo.php",
    "/.htaccess",
    "/robots.txt",
    "/sitemap.xml",
    "/wp-admin",
]


# -------------------------------------------------------------
# 1) Verificar headers de seguranca
# -------------------------------------------------------------

def verificar_headers(url):
    """Verifica headers de seguranca."""
    achados = []
    try:
        r = requests.get(url, timeout=10, verify=False)
        headers = r.headers

        for header, descricao in HEADERS_SEGURANCA.items():
            if header in headers:
                achados.append({
                    "item": f"Header {header}",
                    "valor": headers[header],
                    "nivel": "BOM",
                    "observacao": f"{descricao} - presente",
                })
            else:
                achados.append({
                    "item": f"Header {header}",
                    "valor": "AUSENTE",
                    "nivel": "ATENCAO",
                    "observacao": f"{descricao} - ausente",
                })

        # Server header (versao exposta?)
        server = headers.get("Server", "")
        if server:
            achados.append({
                "item": "Server header",
                "valor": server,
                "nivel": "INFO",
                "observacao": "Versao do servidor exposta",
            })

        # X-Powered-By
        powered = headers.get("X-Powered-By", "")
        if powered:
            achados.append({
                "item": "X-Powered-By",
                "valor": powered,
                "nivel": "ATENCAO",
                "observacao": "Tecnologia exposta (PHP, ASP.NET, etc.)",
            })

    except Exception as e:
        achados.append({
            "item": "Conexao",
            "valor": str(e),
            "nivel": "CRITICO",
            "observacao": "Nao foi possivel conectar",
        })

    return achados


# -------------------------------------------------------------
# 2) Verificar cookies
# -------------------------------------------------------------

def verificar_cookies(url):
    """Verifica flags de seguranca dos cookies."""
    achados = []
    try:
        r = requests.get(url, timeout=10, verify=False)
        cookies = r.cookies

        if not cookies:
            achados.append({
                "item": "Cookies",
                "valor": "Nenhum cookie",
                "nivel": "INFO",
                "observacao": "Site nao define cookies",
            })
            return achados

        for cookie in cookies:
            if not cookie.secure:
                achados.append({
                    "item": f"Cookie {cookie.name}",
                    "valor": "Sem Secure",
                    "nivel": "ATENCAO",
                    "observacao": "Cookie pode ser enviado via HTTP",
                })
            if "httponly" not in str(cookie._rest).lower():
                achados.append({
                    "item": f"Cookie {cookie.name}",
                    "valor": "Sem HttpOnly",
                    "nivel": "ATENCAO",
                    "observacao": "Cookie acessivel via JavaScript (XSS)",
                })

    except Exception:
        pass

    return achados


# -------------------------------------------------------------
# 3) Verificar arquivos expostos
# -------------------------------------------------------------

def verificar_arquivos(url):
    """Verifica se arquivos sensiveis estao expostos."""
    achados = []
    base = url.rstrip("/")

    for arquivo in ARQUIVOS_EXPOSTOS:
        try:
            r = requests.get(base + arquivo, timeout=5, verify=False,
                             allow_redirects=False)
            if r.status_code == 200:
                achados.append({
                    "item": f"Arquivo exposto: {arquivo}",
                    "valor": f"HTTP {r.status_code}",
                    "nivel": "CRITICO",
                    "observacao": f"Arquivo acessivel publicamente",
                })
            elif r.status_code in (301, 302):
                achados.append({
                    "item": f"Redirecionamento: {arquivo}",
                    "valor": f"HTTP {r.status_code}",
                    "nivel": "INFO",
                    "observacao": f"Redireciona para {r.headers.get('Location', '?')}",
                })
        except Exception:
            pass

    if not achados:
        achados.append({
            "item": "Arquivos expostos",
            "valor": "Nenhum",
            "nivel": "BOM",
            "observacao": "Nenhum arquivo sensivel exposto",
        })

    return achados


# -------------------------------------------------------------
# 4) Relatorio
# -------------------------------------------------------------

def resumo_por_nivel(achados):
    contagem = {"CRITICO": 0, "ATENCAO": 0, "BOM": 0, "INFO": 0}
    for a in achados:
        n = a.get("nivel", "INFO")
        contagem[n] = contagem.get(n, 0) + 1
    return contagem


def gerar_relatorio_json(resultado, pasta):
    nome = f"WEBSCAN-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"WEBSCAN-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - WEB SCANNER")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append(f"{'URL':<18}: {resultado['url']}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO")
    L.append("-" * 60)
    for nivel, qtd in resultado["resumo"].items():
        L.append(f"  {nivel:<12}: {qtd}")
    L.append("")
    L.append("-" * 60)
    L.append("ACHADOS")
    L.append("-" * 60)
    for a in resultado["achados"]:
        L.append(f"[{a['nivel']}] {a['item']}")
        L.append(f"    Valor: {a['valor']}")
        L.append(f"    {a['observacao']}")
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

def executar(autorizacao=None, url=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    if not url:
        return {"erro": "URL nao informada. Ex: --url http://localhost/dvwa"}

    print("=" * 60)
    print("CYBERMONITOR - web_scanner")
    print("=" * 60)
    print(f"[*] Alvo: {url}")

    # Desabilita avisos de SSL
    try:
        import urllib3
        urllib3.disable_warnings()
    except Exception:
        pass

    print("[*] Verificando headers...")
    headers = verificar_headers(url)

    print("[*] Verificando cookies...")
    cookies = verificar_cookies(url)

    print("[*] Verificando arquivos expostos...")
    arquivos = verificar_arquivos(url)

    achados = headers + cookies + arquivos
    resumo = resumo_por_nivel(achados)

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "url": url,
        "achados": achados,
        "resumo": resumo,
    }

    registrar_auditoria(
        "web_scanner", "execucao",
        detalhes={"url": url, "total_achados": len(achados)},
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
    parser = argparse.ArgumentParser(description="CyberMonitor - web_scanner")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--url", dest="url", default=None,
                        help="URL alvo (ex: http://localhost/dvwa)")
    args = parser.parse_args()

    resultado = executar(
        autorizacao=args.autorizacao,
        url=args.url,
    )
    if resultado.get("erro"):
        print(f"\nERRO: {resultado['erro']}")
        sys.exit(1)

    r = resultado["resultado"]
    print(f"\nResumo:")
    for nivel, qtd in r["resumo"].items():
        print(f"  {nivel:<12}: {qtd}")
    print(f"\nRelatorios:")
    print(f"  JSON   : {resultado['arquivo_json']}")
    print(f"  TXT    : {resultado['arquivo_txt']}")
    print(f"  SHA-256: {resultado['sha256_json']}")