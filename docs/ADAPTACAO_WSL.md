# Adaptação do CyberMonitor para WSL (Ubuntu)

Documento que registra a adaptação do CyberMonitor — originalmente
desenvolvido para Windows — para rodar também no WSL2 (Ubuntu).

## Motivação

O CyberMonitor foi construído para Windows (usa comandos como
ipconfig, arp -a, ping -n, netsh wlan, netsh advfirewall).
Para ampliar a portabilidade e aprender Linux, adaptamos 9 dos 20
módulos para rodar também no WSL2.

## Resultado

- **9 módulos adaptados** para WSL (detecção de SO + comandos Linux)
- **9 módulos nativos** (funcionam em ambos sem adaptação)
- **2 módulos Windows-only** (não adaptáveis: active_defense, wifi_audit)
- **Total no WSL:** 18 de 20 módulos (90%)
- **Total no Windows:** 20 de 20 módulos (100%)

## Tabela de adaptação

| Módulo | Windows | Linux/WSL |
|---|---|---|
| network_scanner | ping -n -w | ping -c -W |
| router_auditor | ipconfig | ip route |
| arp_monitor | arp -a, ipconfig | ip neigh show, ip route |
| device_scanner | arp -a, ipconfig | ip neigh show, ip route, ip addr |
| os_fingerprint | ping -n | ping -c |
| dns_monitor | Get-DnsClientServerAddress | /etc/resolv.conf |
| network_inventory | ipconfig /all | ip addr, ip route, /etc/resolv.conf |
| port_knock_monitor | Get-NetTCPConnection | ss -tn |
| rogue_dhcp_detector | ipconfig | ip route |

## Como foi adaptado

Cada módulo adaptado usa detecção de SO (platform.system()) para
escolher o comando correto:

Exemplo (network_scanner):

  def ping_host(ip, timeout=500):
      import platform as _plat
      if _plat.system() == "Windows":
          cmd = f"ping -n 1 -w {timeout} {ip}"
          enc = "cp850"
      else:
          cmd = f"ping -c 1 -W 1 {ip}"
          enc = "utf-8"
      try:
          resultado = subprocess.run(cmd, capture_output=True, text=True,
              encoding=enc, errors="replace", timeout=3, shell=True)
          return "ttl=" in resultado.stdout.lower()
      except Exception:
          return False

## Evidências de execução no WSL

Pipeline completo (monitor + reporter) no WSL:

  CYBERMONITOR - monitor (Nivel 2) v4
  Duracao total : 14.38s
  Modulos: device_scanner OK, os_fingerprint OK, inventory_diff OK,
           security_analyzer OK, router_auditor OK
  Pontuacao : 51/100 (D - FRACA)

Pipeline completo (monitor + reporter) no Windows:

  CYBERMONITOR - monitor (Nivel 2) v4
  Duracao total : 14.11s
  Modulos: device_scanner OK, os_fingerprint OK, inventory_diff OK,
           security_analyzer OK, router_auditor OK
  Pontuacao : 66/100 (C - REGULAR)

## Por que o score é diferente

| Area | WSL | Windows |
|---|---|---|
| Wifi | 0/20 (sem netsh wlan) | 0/20 (rede aberta) |
| Firewall | 0/20 (sem netsh advfirewall) | 20/20 (3 perfis ligados) |
| Router | 18/20 | 18/20 |
| Dispositivos | 10/15 | 10/15 |
| Alertas | 8/10 | 8/10 |
| Checklist | 10/15 | 10/15 |
| **Total** | **51/100 (D)** | **66/100 (C)** |

## Limitacoes conhecidas

- **active_defense:** usa Tkinter (GUI), PowerShell, netsh advfirewall — nao adaptavel
- **wifi_audit:** usa netsh wlan — o WSL2 nao acessa a placa Wi-Fi
- **network_inventory no WSL:** gera INVENTARIO-*.json com dados do WSL —
  pode sobrescrever o inventario do Windows (rodar no Windows antes do reporter)

## O que este documento demonstra

- Capacidade de adaptar codigo Windows-only para Linux
- Uso de deteccao de SO (platform.system())
- Comandos Linux: ip route, ip neigh, ip addr, ss, /etc/resolv.conf
- Documentacao tecnica de projeto

