# net-health-monitor 🌐⚡

Ferramenta CLI em **Python** (sem dependências externas) para **diagnóstico ativo e monitoramento concorrente de redes** voltada a ambientes de **NOC, provedores (ISP/FTTx) e infraestrutura crítica**.

> Todos os endereços IP do inventário de exemplo utilizam faixas oficiais de documentação (**RFC 5737**: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), sem exposição de dados reais.

---

## Principais Recursos
- **Execução concorrente (`ThreadPoolExecutor`):** valida dezenas de roteadores, switches, OLTs GPON e servidores DNS em paralelo.
- **Sondagem ICMP multiplataforma:** extrai perda de pacotes e latência (mín/méd/máx) no **Linux**, **macOS** e **Windows** (PT-BR e EN).
- **Validação de serviços TCP:** testa portas críticas (`SSH/22`, `DNS/53`, `BGP/179`, `HTTPS/443`, `WinBox/8291`) medindo tempo de handshake.
- **Classificação automática de SLA:** categoriza cada equipamento em `OK`, `DEGRADED` ou `DOWN` segundo limiares configuráveis por dispositivo.
- **Integração com automação:** retorna códigos de saída padronizados (`0 = OK`, `1 = DEGRADED`, `2 = DOWN`) e exporta relatórios em **JSON** e **CSV**.
- **Modo demonstração (`--simulate`):** permite testar e visualizar relatórios completos offline, sem precisar de equipamentos conectados.

---

## Como Executar

### 1. Modo demonstração (offline)
```bash
python net_health_monitor.py --simulate --export-json reports/health.json --export-csv reports/health.csv
```

### 2. Modo ativo com seu inventário
```bash
python net_health_monitor.py --inventory inventory.example.json --workers 10 --count 4 --timeout 2
```

### 3. Executar os testes automatizados
```bash
python -m unittest discover -v
```

---

## Autor
**Natanael Brito** — Redes, Infraestrutura Crítica & Automação (Python, Linux & IA)  
[LinkedIn](https://www.linkedin.com/in/natanael-romario/) · [GitHub](https://github.com/NatanaelRomario)
