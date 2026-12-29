"""Testes do sectools — sem rede externa, só lógica e localhost."""
import io
import json
import socket
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import honeypot
import rat_hunt
import web_scanner


class TestFormParser(unittest.TestCase):
    def test_extrai_form_post_e_inputs(self):
        parser = web_scanner.FormParser()
        parser.feed(
            '<form action="/login" method="POST">'
            '<input name="user" type="text">'
            '<input name="pass" type="password">'
            '<input name="csrf" type="hidden"></form>'
        )
        self.assertEqual(len(parser.forms), 1)
        form = parser.forms[0]
        self.assertEqual(form["action"], "/login")
        self.assertEqual(form["method"], "post")
        self.assertEqual([i["name"] for i in form["inputs"]], ["user", "pass", "csrf"])

    def test_sem_form_retorna_vazio(self):
        parser = web_scanner.FormParser()
        parser.feed("<html><body>sem formulário</body></html>")
        self.assertEqual(parser.forms, [])


class TestScannerEscopo(unittest.TestCase):
    def setUp(self):
        self.scanner = web_scanner.Scanner("https://meusite.com", delay=0)

    def test_mesmo_host_permitido(self):
        self.assertTrue(self.scanner._same_host("https://meusite.com/admin"))

    def test_outro_host_bloqueado(self):
        self.assertFalse(self.scanner._same_host("https://outrosite.com/"))

    def test_registra_finding(self):
        self.scanner.add("ALTO", "Header ausente", "CSP")
        self.assertEqual(self.scanner.findings[0]["level"], "ALTO")


class TestRatHunt(unittest.TestCase):
    def test_ip_publico_e_externo(self):
        self.assertTrue(rat_hunt._is_external("8.8.8.8"))

    def test_ip_privado_nao_e_externo(self):
        self.assertFalse(rat_hunt._is_external("192.168.0.10"))
        self.assertFalse(rat_hunt._is_external("127.0.0.1"))

    def test_ip_invalido(self):
        self.assertFalse(rat_hunt._is_external("nao-e-ip"))

    def test_flag_conexao_porta_suspeita(self):
        rows = [
            {"laddr": "192.168.0.10:51000", "raddr": "203.0.113.5:4444",
             "status": "ESTABLISHED", "pid": 123, "proc": "python3"},
            {"laddr": "192.168.0.10:51001", "raddr": "142.250.0.1:443",
             "status": "ESTABLISHED", "pid": 124, "proc": "chrome"},
        ]
        with redirect_stdout(io.StringIO()):
            flagged = rat_hunt.flag_connections(rows)
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["pid"], 123)


class TestHoneypot(unittest.TestCase):
    def test_portas_padrao_tem_banner(self):
        for port in honeypot.DEFAULT_PORTS:
            self.assertIn(port, honeypot.BANNERS)

    def test_log_event_escreve_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "honeypot.jsonl"
            with redirect_stdout(io.StringIO()):
                honeypot.log_event(str(log), {
                    "event": "connection", "src_ip": "198.51.100.7",
                    "src_port": 40000, "dst_port": 2222, "bytes": 4,
                })
            event = json.loads(log.read_text(encoding="utf-8").strip())
            self.assertEqual(event["src_ip"], "198.51.100.7")
            self.assertIn("ts", event)

    def test_handle_client_registra_payload(self):
        client, server = socket.socketpair()
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "honeypot.jsonl"
            client.sendall(b"SSH-2.0-teste\r\n")
            client.shutdown(socket.SHUT_WR)
            with redirect_stdout(io.StringIO()):
                honeypot.handle_client(server, ("198.51.100.9", 41000), 2222, str(log))
            event = json.loads(log.read_text(encoding="utf-8").strip())
            self.assertEqual(event["dst_port"], 2222)
            self.assertGreater(event["bytes"], 0)


if __name__ == "__main__":
    unittest.main()
