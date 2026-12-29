#!/usr/bin/env python3
"""
net-health-monitor: Ferramenta CLI em Python para diagnóstico ativo e
monitoramento concorrente de dispositivos e serviços críticos de rede (NOC/ISP).

Recursos:
- Verificação concorrente (ThreadPoolExecutor) de ICMP (latência e perda de pacotes)
- Validação de conectividade TCP em portas críticas (SSH, BGP, DNS, HTTPS, WinBox)
- Classificação automática de saúde (OK, DEGRADED, DOWN) por limiares configuráveis
- Exportação de relatórios estruturados em tabela no terminal, JSON e CSV
- Modo --simulate para demonstração offline sem depender de equipamentos reais
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import platform
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("net_health_monitor")


@dataclass
class DeviceTarget:
    """Representa um equipamento ou serviço alvo no inventário de monitoramento."""

    name: str
    host: str
    role: str = "network-device"
    vendor: str = "Generic"
    tcp_ports: list[int] = field(default_factory=list)
    latency_warn_ms: float = 50.0
    loss_warn_pct: float = 5.0


@dataclass
class PortCheckResult:
    """Resultado da sondagem TCP em uma porta específica."""

    port: int
    open: bool
    latency_ms: float | None = None
    error: str | None = None


@dataclass
class DeviceHealthResult:
    """Resultado consolidado de diagnóstico de saúde de um dispositivo."""

    name: str
    host: str
    role: str
    vendor: str
    reachable: bool
    packet_loss_pct: float
    rtt_min_ms: float | None
    rtt_avg_ms: float | None
    rtt_max_ms: float | None
    tcp_checks: list[PortCheckResult]
    status: str  # OK | DEGRADED | DOWN
    notes: list[str]
    checked_at: str


def parse_ping_output(output: str, is_windows: bool) -> tuple[float, float | None, float | None, float | None]:
    """
    Extrai (packet_loss_pct, rtt_min_ms, rtt_avg_ms, rtt_max_ms) da saída do comando ping.
    Compatível com Windows (EN e PT-BR) e Linux/macOS.
    """
    loss_pct = 100.0
    rtt_min: float | None = None
    rtt_avg: float | None = None
    rtt_max: float | None = None

    # Loss percentage: e.g. "(0% loss)", "(0% de perda)", "0% packet loss"
    loss_match = re.search(r"(\d+(?:[.,]\d+)?)\s*%\s*(?:packet\s+)?(?:loss|de\s+perda|perdidos?)", output, re.IGNORECASE)
    if loss_match:
        loss_pct = float(loss_match.group(1).replace(",", "."))

    if is_windows:
        # EN: Minimum = 12ms, Maximum = 18ms, Average = 14ms
        # PT-BR: Mínimo = 12ms, Máximo = 18ms, Média = 14ms
        win_rtt = re.search(
            r"(?:Minimum|M[ií]nimo)\s*=\s*(\d+)ms,\s*(?:Maximum|M[aá]ximo)\s*=\s*(\d+)ms,\s*(?:Average|M[eé]dia)\s*=\s*(\d+)ms",
            output,
            re.IGNORECASE,
        )
        if win_rtt:
            rtt_min = float(win_rtt.group(1))
            rtt_max = float(win_rtt.group(2))
            rtt_avg = float(win_rtt.group(3))
    else:
        # Linux/macOS: rtt min/avg/max/mdev = 10.123/12.456/15.789/1.234 ms
        unix_rtt = re.search(
            r"=\s*(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)/(\d+(?:\.\d+)?)",
            output,
        )
        if unix_rtt:
            rtt_min = float(unix_rtt.group(1))
            rtt_avg = float(unix_rtt.group(2))
            rtt_max = float(unix_rtt.group(3))

    return loss_pct, rtt_min, rtt_avg, rtt_max


def run_icmp_ping(host: str, count: int = 3, timeout_sec: float = 2.0) -> tuple[bool, float, float | None, float | None, float | None]:
    """Executa ping ICMP de forma segura (sem shell=True) e retorna métricas."""
    is_windows = platform.system().lower().startswith("win")
    if is_windows:
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout_sec * 1000)), host]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(max(1, int(timeout_sec))), host]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=(timeout_sec * count) + 4,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        loss_pct, rtt_min, rtt_avg, rtt_max = parse_ping_output(combined, is_windows=is_windows)
        reachable = loss_pct < 100.0
        return reachable, loss_pct, rtt_min, rtt_avg, rtt_max
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("Falha ao executar ping em %s: %s", host, exc)
        return False, 100.0, None, None, None


def check_tcp_port(host: str, port: int, timeout_sec: float = 2.0) -> PortCheckResult:
    """Testa conectividade TCP em uma porta e mede o tempo do handshake."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout_sec):
            elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
            return PortCheckResult(port=port, open=True, latency_ms=elapsed_ms)
    except OSError as exc:
        return PortCheckResult(port=port, open=False, error=type(exc).__name__)


def classify_health(
    target: DeviceTarget,
    reachable: bool,
    loss_pct: float,
    rtt_avg_ms: float | None,
    tcp_checks: list[PortCheckResult],
) -> tuple[str, list[str]]:
    """Classifica o status do equipamento em OK, DEGRADED ou DOWN."""
    notes: list[str] = []
    closed_ports = [c.port for c in tcp_checks if not c.open]

    if not reachable:
        notes.append("Host inacessível via ICMP (100% perda)")
        return "DOWN", notes

    degraded = False
    if loss_pct >= target.loss_warn_pct:
        degraded = True
        notes.append(f"Perda de pacotes elevada ({loss_pct:.1f}% >= {target.loss_warn_pct:.1f}%)")

    if rtt_avg_ms is not None and rtt_avg_ms >= target.latency_warn_ms:
        degraded = True
        notes.append(f"Latência acima do limiar ({rtt_avg_ms:.1f}ms >= {target.latency_warn_ms:.1f}ms)")

    if closed_ports:
        degraded = True
        ports_str = ", ".join(str(p) for p in closed_ports)
        notes.append(f"Portas TCP indisponíveis: {ports_str}")

    if not notes:
        notes.append("Operação normal dentro dos parâmetros de SLA")

    return ("DEGRADED" if degraded else "OK"), notes


def check_device_live(target: DeviceTarget, ping_count: int, timeout_sec: float) -> DeviceHealthResult:
    """Executa diagnóstico completo (ICMP + TCP) em um dispositivo real."""
    reachable, loss_pct, rtt_min, rtt_avg, rtt_max = run_icmp_ping(
        target.host, count=ping_count, timeout_sec=timeout_sec
    )
    tcp_results = [check_tcp_port(target.host, port, timeout_sec=timeout_sec) for port in target.tcp_ports]
    status, notes = classify_health(target, reachable, loss_pct, rtt_avg, tcp_results)
    return DeviceHealthResult(
        name=target.name,
        host=target.host,
        role=target.role,
        vendor=target.vendor,
        reachable=reachable,
        packet_loss_pct=loss_pct,
        rtt_min_ms=rtt_min,
        rtt_avg_ms=rtt_avg,
        rtt_max_ms=rtt_max,
        tcp_checks=tcp_results,
        status=status,
        notes=notes,
        checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def check_device_simulated(target: DeviceTarget, index: int) -> DeviceHealthResult:
    """
    Gera telemetria determinística e realista para demonstração offline
    com cenários de SLA normal, degradação de latência/porta e queda de link.
    """
    scenario = index % 4
    if scenario == 0:
        reachable, loss_pct, rtt_min, rtt_avg, rtt_max = True, 0.0, 2.1, 3.4, 5.0
        tcp_results = [PortCheckResult(port=p, open=True, latency_ms=3.8) for p in target.tcp_ports]
    elif scenario == 1:
        reachable, loss_pct, rtt_min, rtt_avg, rtt_max = True, 0.0, 8.4, 11.2, 14.9
        tcp_results = [PortCheckResult(port=p, open=True, latency_ms=12.1) for p in target.tcp_ports]
    elif scenario == 2:
        # Cenário de degradação: latência acima do SLA e leve perda de pacotes
        reachable = True
        loss_pct = max(target.loss_warn_pct + 5.0, 10.0)
        rtt_avg = round(target.latency_warn_ms + 34.5, 1)
        rtt_min = round(rtt_avg - 12.0, 1)
        rtt_max = round(rtt_avg + 21.0, 1)
        tcp_results = [
            PortCheckResult(port=p, open=(i == 0), latency_ms=rtt_avg if i == 0 else None, error=None if i == 0 else "TimeoutError")
            for i, p in enumerate(target.tcp_ports)
        ]
    else:
        # Cenário de indisponibilidade crítica
        reachable, loss_pct, rtt_min, rtt_avg, rtt_max = False, 100.0, None, None, None
        tcp_results = [PortCheckResult(port=p, open=False, error="TimeoutError") for p in target.tcp_ports]

    status, notes = classify_health(target, reachable, loss_pct, rtt_avg, tcp_results)
    return DeviceHealthResult(
        name=target.name,
        host=target.host,
        role=target.role,
        vendor=target.vendor,
        reachable=reachable,
        packet_loss_pct=loss_pct,
        rtt_min_ms=rtt_min,
        rtt_avg_ms=rtt_avg,
        rtt_max_ms=rtt_max,
        tcp_checks=tcp_results,
        status=status,
        notes=notes,
        checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def load_inventory(path: Path) -> list[DeviceTarget]:
    """Carrega e valida o arquivo JSON de inventário."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("O inventário JSON deve conter uma lista de dispositivos.")

    targets: list[DeviceTarget] = []
    for item in raw:
        targets.append(
            DeviceTarget(
                name=item["name"],
                host=item["host"],
                role=item.get("role", "network-device"),
                vendor=item.get("vendor", "Generic"),
                tcp_ports=[int(p) for p in item.get("tcp_ports", [])],
                latency_warn_ms=float(item.get("latency_warn_ms", 50.0)),
                loss_warn_pct=float(item.get("loss_warn_pct", 5.0)),
            )
        )
    return targets


def run_monitor(
    targets: list[DeviceTarget],
    workers: int = 8,
    ping_count: int = 3,
    timeout_sec: float = 2.0,
    simulate: bool = False,
) -> list[DeviceHealthResult]:
    """Executa o monitoramento de todos os dispositivos em paralelo."""
    if simulate:
        return [check_device_simulated(target, idx) for idx, target in enumerate(targets)]

    results: list[DeviceHealthResult] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets) or 1))) as executor:
        future_map = {
            executor.submit(check_device_live, target, ping_count, timeout_sec): target
            for target in targets
        }
        for future in as_completed(future_map):
            results.append(future.result())

    # Preserva a ordem original do inventário
    order = {t.name: i for i, t in enumerate(targets)}
    results.sort(key=lambda r: order.get(r.name, 9999))
    return results


def format_terminal_table(results: list[DeviceHealthResult]) -> str:
    """Formata os resultados em tabela legível para operação de NOC."""
    headers = ["STATUS", "DISPOSITIVO", "HOST", "VENDOR", "PERDA", "RTT MÉDIO", "PORTAS TCP", "OBSERVAÇÃO"]
    rows: list[list[str]] = []

    for r in results:
        rtt_str = f"{r.rtt_avg_ms:.1f} ms" if r.rtt_avg_ms is not None else "N/A"
        ports_str = (
            ", ".join(f"{c.port}:{'OK' if c.open else 'FAIL'}" for c in r.tcp_checks)
            if r.tcp_checks
            else "-"
        )
        rows.append(
            [
                r.status,
                r.name,
                r.host,
                r.vendor,
                f"{r.packet_loss_pct:.0f}%",
                rtt_str,
                ports_str,
                "; ".join(r.notes),
            ]
        )

    widths = [max(len(h), *(len(row[i]) for row in rows)) if rows else len(h) for i, h in enumerate(headers)]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    header_line = "| " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)) + " |"
    body_lines = [
        "| " + " | ".join(row[i].ljust(widths[i]) for i, _ in enumerate(headers)) + " |"
        for row in rows
    ]

    summary_ok = sum(1 for r in results if r.status == "OK")
    summary_deg = sum(1 for r in results if r.status == "DEGRADED")
    summary_down = sum(1 for r in results if r.status == "DOWN")
    footer = f"\nResumo NOC: {len(results)} dispositivos | OK: {summary_ok} | DEGRADED: {summary_deg} | DOWN: {summary_down}"

    return "\n".join([sep, header_line, sep, *body_lines, sep, footer])


def export_json(results: list[DeviceHealthResult], path: Path) -> None:
    """Exporta resultados detalhados em JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": {
            "total": len(results),
            "ok": sum(1 for r in results if r.status == "OK"),
            "degraded": sum(1 for r in results if r.status == "DEGRADED"),
            "down": sum(1 for r in results if r.status == "DOWN"),
        },
        "devices": [asdict(r) for r in results],
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def export_csv(results: list[DeviceHealthResult], path: Path) -> None:
    """Exporta resumo tabular em CSV para planilhas ou ingestão em BI."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["checked_at", "status", "name", "host", "role", "vendor", "packet_loss_pct", "rtt_avg_ms", "tcp_ports", "notes"]
        )
        for r in results:
            ports = "; ".join(f"{c.port}:{'UP' if c.open else 'DOWN'}" for c in r.tcp_checks)
            writer.writerow(
                [
                    r.checked_at,
                    r.status,
                    r.name,
                    r.host,
                    r.role,
                    r.vendor,
                    r.packet_loss_pct,
                    "" if r.rtt_avg_ms is None else r.rtt_avg_ms,
                    ports,
                    " | ".join(r.notes),
                ]
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Diagnóstico ativo e monitoramento concorrente de redes (ICMP + TCP + SLA)."
    )
    parser.add_argument(
        "-i",
        "--inventory",
        type=Path,
        default=Path(__file__).parent / "inventory.example.json",
        help="Caminho para o arquivo JSON de inventário (padrão: inventory.example.json).",
    )
    parser.add_argument("-w", "--workers", type=int, default=8, help="Número de threads paralelas (padrão: 8).")
    parser.add_argument("-c", "--count", type=int, default=3, help="Quantidade de pacotes ICMP por host (padrão: 3).")
    parser.add_argument("-t", "--timeout", type=float, default=2.0, help="Timeout em segundos por checagem (padrão: 2.0).")
    parser.add_argument("--simulate", action="store_true", help="Executa em modo demonstração offline com dados simulados.")
    parser.add_argument("--export-json", type=Path, help="Exporta o relatório completo em JSON.")
    parser.add_argument("--export-csv", type=Path, help="Exporta o relatório tabular em CSV.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = load_inventory(args.inventory)

    mode_label = "SIMULADO (DEMO)" if args.simulate else "ATIVO (ICMP + TCP)"
    logger.info("Iniciando diagnóstico em %d dispositivos [modo: %s]...", len(targets), mode_label)

    results = run_monitor(
        targets=targets,
        workers=args.workers,
        ping_count=args.count,
        timeout_sec=args.timeout,
        simulate=args.simulate,
    )

    print(format_terminal_table(results))

    if args.export_json:
        export_json(results, args.export_json)
        logger.info("Relatório JSON salvo em: %s", args.export_json)

    if args.export_csv:
        export_csv(results, args.export_csv)
        logger.info("Relatório CSV salvo em: %s", args.export_csv)

    # Códigos de saída compatíveis com scripts de automação / Zabbix / cron
    if any(r.status == "DOWN" for r in results):
        return 2
    if any(r.status == "DEGRADED" for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
