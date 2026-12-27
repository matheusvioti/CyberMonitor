# =============================================================
# CyberMonitor - network_inventory2.py (Windows + Linux/WSL)
# =============================================================

import subprocess
import re
import json
import os
import platform
import unicodedata
from datetime import datetime

def normalizar(texto):
    texto = unicodedata.normalize("NFD", str(texto))
    return "".join(c for c in texto if unicodedata.category(c) != "Mn").lower()

def executar_ipconfig():
    if platform.system() == "Windows":
        try:
            r = subprocess.run(["ipconfig", "/all"], capture_output=True,
                text=True, encoding="cp850", errors="replace", timeout=15)
            return r.stdout
        except Exception as e:
            print("Erro:", e)
            return ""
    else:
        saida = ""
        try:
            r1 = subprocess.run(["ip", "addr"], capture_output=True, text=True, timeout=10)
            saida += "=== IP ADDR ===\n" + r1.stdout
            r2 = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=10)
            saida += "\n=== IP ROUTE ===\n" + r2.stdout
            with open("/etc/resolv.conf", "r") as f:
                saida += "\n=== RESOLV.CONF ===\n" + f.read()
        except Exception as e:
            print("Erro:", e)
        return saida

def extrair_valor(bloco, campo):
    if platform.system() == "Windows":
        campo_norm = normalizar(campo)
        for linha in bloco.splitlines():
            if campo_norm not in normalizar(linha):
                continue
            if ":" in linha:
                valor = linha.rsplit(":", 1)[-1].strip()
                m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", valor)
                if m:
                    return m.group(0)
        return "NAO IDENTIFICADO"
    else:
        alvo = campo.lower()
        if alvo == "ipv4":
            m = re.search(r"inet (\d{1,3}(?:\.\d{1,3}){3})/", bloco)
            if m:
                return m.group(1)
        elif alvo == "gateway":
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", bloco)
            if m:
                return m.group(1)
        elif alvo == "dhcp":
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", bloco)
            if m:
                return m.group(1)
        return "NAO IDENTIFICADO"

def extrair_dns(bloco):
    if platform.system() == "Windows":
        dns = []
        coletando = False
        for linha in bloco.splitlines():
            normal = normalizar(linha)
            if "servidores dns" in normal:
                coletando = True
            elif coletando and ":" in linha:
                break
            if coletando:
                ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", linha)
                dns.extend(ips)
        return list(dict.fromkeys(dns))
    else:
        dns = []
        for linha in bloco.splitlines():
            linha = linha.strip()
            if linha.startswith("nameserver"):
                partes = linha.split()
                if len(partes) >= 2:
                    ip = partes[1]
                    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
                        dns.append(ip)
        return list(dict.fromkeys(dns))

def coletar_inventario():
    dados = executar_ipconfig()
    if not dados:
        return []
    if platform.system() == "Windows":
        linhas = dados.splitlines()
        inicios = []
        for indice, linha in enumerate(linhas):
            if normalizar(linha.strip()).startswith("adaptador "):
                inicios.append(indice)
        adaptadores = []
        for posicao, inicio in enumerate(inicios):
            fim = inicios[posicao + 1] if posicao + 1 < len(inicios) else len(linhas)
            bloco = "\n".join(linhas[inicio:fim])
            titulo = linhas[inicio].strip()
            adaptadores.append({
                "adaptador": titulo,
                "ipv4": extrair_valor(bloco, "Endereco IPv4"),
                "gateway": extrair_valor(bloco, "Gateway Padrao"),
                "dhcp": extrair_valor(bloco, "Servidor DHCP"),
                "dns": extrair_dns(bloco),
            })
        return adaptadores
    else:
        adaptadores = []
        linhas = dados.splitlines()
        try:
            bloco_route = dados.split("=== IP ROUTE ===")[1]
        except IndexError:
            bloco_route = ""
        try:
            bloco_dns = dados.split("=== RESOLV.CONF ===")[1]
        except IndexError:
            bloco_dns = ""
        interfaces = []
        for i, linha in enumerate(linhas):
            if re.match(r"^\d+: ", linha):
                interfaces.append(i)
        for pos, inicio in enumerate(interfaces):
            fim = interfaces[pos + 1] if pos + 1 < len(interfaces) else len(linhas)
            bloco = "\n".join(linhas[inicio:fim])
            titulo = linhas[inicio].strip()
            if "loopback" in titulo.lower():
                continue
            ipv4 = extrair_valor(bloco, "ipv4")
            if ipv4 == "NAO IDENTIFICADO":
                continue
            adaptadores.append({
                "adaptador": titulo,
                "ipv4": ipv4,
                "gateway": extrair_valor(bloco_route, "gateway"),
                "dhcp": extrair_valor(bloco_route, "dhcp"),
                "dns": extrair_dns(bloco_dns),
            })
        return adaptadores

def salvar_relatorio(inventario):
    os.makedirs("reports", exist_ok=True)
    nome = datetime.now().strftime("INVENTARIO-%Y%m%d-%H%M%S.json")
    caminho = os.path.join("reports", nome)
    with open(caminho, "w", encoding="utf-8") as arquivo:
        json.dump(inventario, arquivo, indent=4, ensure_ascii=False)
    return caminho

def executar():
    print("\n===== INVENTARIO DE REDE =====")
    inventario = coletar_inventario()
    if not inventario:
        print("Nenhum adaptador identificado.")
        return
    for item in inventario:
        print("\nADAPTADOR:", item["adaptador"])
        print("IPv4:", item["ipv4"])
        print("Gateway:", item["gateway"])
        print("DHCP:", item["dhcp"])
        print("DNS:", ", ".join(item["dns"]) or "NAO IDENTIFICADO")
    caminho = salvar_relatorio(inventario)
    print("\nRelatorio salvo:", caminho)

if __name__ == "__main__":
    executar()

