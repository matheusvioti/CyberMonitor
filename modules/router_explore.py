# =============================================================
# CyberMonitor - Modulo: router_explore.py
# Script exploratorio (SO LEITURA).
# Faz login no painel do roteador e salva o HTML das paginas
# principais em reports/router_explore/.
# NAO altera nenhuma configuracao.
# =============================================================

import os
import sys
import re
import argparse
import getpass
from urllib.parse import urljoin, urlparse

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

import requests
from modules._common import pasta_reports

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:
    pass


def _pasta_saida():
    p = os.path.join(pasta_reports(), "router_explore")
    os.makedirs(p, exist_ok=True)
    return p


def _salvar(nome, conteudo):
    p = os.path.join(_pasta_saida(), nome)
    with open(p, "w", encoding="utf-8") as f:
        f.write(conteudo)
    return p


def _extrair_links(html, base):
    """Extrai todos os href/src do HTML."""
    links = set()
    for m in re.finditer(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', html):
        url = m.group(1)
        if url.startswith("#") or url.startswith("javascript:"):
            continue
        full = urljoin(base, url)
        if urlparse(full).netloc == urlparse(base).netloc:
            links.add(full)
    return sorted(links)


def explorar(ip, usuario, senha):
    base = f"http://{ip}/"
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 CyberMonitor"})

    print(f"[*] GET {base}")
    try:
        r = session.get(base, timeout=10)
        print(f"    Status: {r.status_code}")
        print(f"    Tamanho: {len(r.text)} bytes")
        print(f"    URL final: {r.url}")
        _salvar("00_login.html", r.text)
    except Exception as e:
        print(f"[!] Erro no GET inicial: {e}")
        return

    # Tentar login (a maioria dos Mercusys usa POST com user/pass)
    print(f"\n[*] Tentando login em {base}")
    tentativas = [
        {"user": usuario, "pass": senha},
        {"username": usuario, "password": senha},
        {"user": usuario, "password": senha},
        {"usr": usuario, "pwd": senha},
    ]
    for data in tentativas:
        try:
            r = session.post(base, data=data, timeout=10, allow_redirects=True)
            if r.status_code == 200 and "login" not in r.text.lower()[:500]:
                print(f"    Login tentado com {list(data.keys())}: sucesso aparente")
                _salvar("01_pos_login.html", r.text)
                break
        except Exception as e:
            print(f"    Tentativa {list(data.keys())}: erro {e}")

    # Visitar paginas comuns
    paginas = [
        "wps", "wireless/wps", "wireless", "guest", "guest_network",
        "wireless/guest", "admin", "firmware", "system/firmware",
        "system", "status", "main", "index",
    ]
    for p in paginas:
        url = base + p
        try:
            r = session.get(url, timeout=5)
            if r.status_code == 200 and len(r.text) > 200:
                nome = f"pag_{p.replace('/', '_')}.html"
                _salvar(nome, r.text)
                print(f"    [{r.status_code}] {url} -> {nome} ({len(r.text)} bytes)")
        except Exception:
            pass

    # Extrair links da pagina inicial
    print(f"\n[*] Links encontrados na pagina inicial:")
    html_ini = ""
    try:
        with open(os.path.join(_pasta_saida(), "00_login.html"), "r", encoding="utf-8") as f:
            html_ini = f.read()
    except Exception:
        pass

    for link in _extrair_links(html_ini, base):
        print(f"    {link}")

    print(f"\n[+] Concluido. HTMLs em: {_pasta_saida()}")
    print("    Analise os arquivos .html para ver a estrutura do painel.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - router_explore (so leitura)")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--ip", default="192.168.1.1")
    parser.add_argument("--usuario", default="admin")
    args = parser.parse_args()

    senha = getpass.getpass("Senha admin do roteador: ")
    explorar(args.ip, args.usuario, senha)