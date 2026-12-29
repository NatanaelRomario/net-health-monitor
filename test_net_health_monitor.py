"""Testes automatizados para net-health-monitor."""

from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path

import net_health_monitor as nhm


class TestNetHealthMonitor(unittest.TestCase):
    def test_parse_ping_windows_ptbr(self) -> None:
        sample = """
        Disparando 192.0.2.1 com 32 bytes de dados:
        Estatísticas do Ping para 192.0.2.1:
            Pacotes: Enviados = 3, Recebidos = 3, Perdidos = 0 (0% de perda),
        Aproximar um número redondo de vezes em milissegundos:
            Mínimo = 4ms, Máximo = 9ms, Média = 6ms
        """
        loss, rtt_min, rtt_avg, rtt_max = nhm.parse_ping_output(sample, is_windows=True)
        self.assertEqual(loss, 0.0)
        self.assertEqual((rtt_min, rtt_avg, rtt_max), (4.0, 6.0, 9.0))

    def test_parse_ping_linux(self) -> None:
        sample = """
        3 packets transmitted, 3 received, 0% packet loss, time 2003ms
        rtt min/avg/max/mdev = 2.110/3.450/4.980/0.820 ms
        """
        loss, rtt_min, rtt_avg, rtt_max = nhm.parse_ping_output(sample, is_windows=False)
        self.assertEqual(loss, 0.0)
        self.assertAlmostEqual(rtt_min or 0.0, 2.11)
        self.assertAlmostEqual(rtt_avg or 0.0, 3.45)
        self.assertAlmostEqual(rtt_max or 0.0, 4.98)

    def test_classify_health_states(self) -> None:
        target = nhm.DeviceTarget(
            name="core-cisco-01",
            host="192.0.2.1",
            tcp_ports=[22, 179],
            latency_warn_ms=25.0,
            loss_warn_pct=2.0,
        )
        ok_ports = [nhm.PortCheckResult(22, True, 2.0), nhm.PortCheckResult(179, True, 3.0)]
        status_ok, _ = nhm.classify_health(target, True, 0.0, 10.0, ok_ports)
        self.assertEqual(status_ok, "OK")

        status_deg, notes_deg = nhm.classify_health(target, True, 0.0, 45.0, ok_ports)
        self.assertEqual(status_deg, "DEGRADED")
        self.assertTrue(any("Latência" in n for n in notes_deg))

        status_down, _ = nhm.classify_health(target, False, 100.0, None, [])
        self.assertEqual(status_down, "DOWN")

    def test_tcp_check_real_local_socket(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            result = nhm.check_tcp_port("127.0.0.1", port, timeout_sec=1.0)
            self.assertTrue(result.open)
            self.assertIsNotNone(result.latency_ms)

    def test_simulated_monitor_and_exports(self) -> None:
        inventory_path = Path(__file__).parent / "inventory.example.json"
        targets = nhm.load_inventory(inventory_path)
        results = nhm.run_monitor(targets, simulate=True)
        self.assertEqual(len(results), len(targets))

        table = nhm.format_terminal_table(results)
        self.assertIn("core-cisco-01", table)
        self.assertIn("Resumo NOC:", table)

        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = Path(tmpdir) / "report.json"
            csv_out = Path(tmpdir) / "report.csv"
            nhm.export_json(results, json_out)
            nhm.export_csv(results, csv_out)

            data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["total"], len(targets))
            self.assertTrue(csv_out.read_text(encoding="utf-8").startswith("checked_at,status,name"))


if __name__ == "__main__":
    unittest.main()
