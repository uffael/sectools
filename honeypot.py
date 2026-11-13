#!/usr/bin/env python3
"""
honeypot.py — Honeypot de BAIXA INTERAÇÃO para a SUA própria rede/lab.

Ideia: abre portas que "parecem" serviços reais (SSH, HTTP, Telnet...),
mas NÃO dão acesso a nada. Ele só:
  - aceita a conexão,
  - mostra um banner falso,
  - registra IP de origem, porta, horário e os bytes que o cliente mandou,
  - encerra.

Para que serve: detectar varreduras e tentativas de intrusão na SUA rede.
Qualquer conexão a uma porta-isca é suspeita por definição (ninguém
legítimo deveria falar com um serviço que não existe).

AVISOS IMPORTANTES:
  - Rode só em rede/host que você administra. É uma ferramenta defensiva.
  - NÃO exponha um honeypot na internet pública sem entender o risco:
    coloque em VM/segmento isolado. Ele não "contra-ataca" ninguém —
    só observa e registra (isso é o certo, legal e seguro).
  - Portas < 1024 exigem root. Por padrão usamos portas altas (seguro).

Uso:
  python3 honeypot.py                         # portas padrão altas
  python3 honeypot.py --ports 2222 8080 2323
  python3 honeypot.py --log honeypot.jsonl
"""

import argparse
import datetime as dt
import json
import socket
import threading

# Banners falsos por porta "clássica". Só enfeite — nenhum serviço real atrás.
BANNERS = {
    22: b"SSH-2.0-OpenSSH_8.9\r\n",
    2222: b"SSH-2.0-OpenSSH_8.9\r\n",
    23: b"\xff\xfd\x18\xff\xfd\x1flogin: ",
    2323: b"login: ",
    21: b"220 FTP server ready\r\n",
    80: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n<html><body>It works</body></html>",
    8080: b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<html><body>ok</body></html>",
    3306: b"\x4a\x00\x00\x00\x0a5.7.33\x00",  # handshake MySQL falso
}

DEFAULT_PORTS = [2222, 2323, 8080]
_log_lock = threading.Lock()


def log_event(log_path, event):
    event["ts"] = dt.datetime.now(dt.timezone.utc).isoformat()
    line = json.dumps(event, ensure_ascii=False)
    with _log_lock:
        print(f"[!] {event['ts']} {event['src_ip']}:{event['src_port']} "
              f"-> porta {event['dst_port']}  ({event.get('bytes', 0)} bytes)")
        if log_path:
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")


def handle_client(conn, addr, port, log_path):
    src_ip, src_port = addr[0], addr[1]
    data = b""
    try:
        conn.settimeout(5.0)
        banner = BANNERS.get(port)
        if banner:
            conn.sendall(banner)
        # Lê o que o cliente mandar (ex.: comando, payload de exploit), sem reagir.
        try:
            chunk = conn.recv(4096)
            while chunk:
                data += chunk
                if len(data) >= 8192:
                    break
                conn.settimeout(1.0)
                chunk = conn.recv(4096)
        except socket.timeout:
            pass
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

    # 'latin-1' + repr evita quebrar com bytes binários nos logs.
    payload = data.decode("latin-1", "replace") if data else ""
    log_event(
        log_path,
        {
            "event": "connection",
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_port": port,
            "bytes": len(data),
            "payload_preview": repr(payload[:500]),
        },
    )


def listen_on(port, log_path):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", port))
    except PermissionError:
        print(f"[x] Sem permissão para porta {port} (use porta > 1024 ou rode como root).")
        return
    except OSError as e:
        print(f"[x] Não consegui abrir porta {port}: {e}")
        return
    srv.listen(50)
    print(f"[+] Isca ativa na porta {port}")
    while True:
        try:
            conn, addr = srv.accept()
        except OSError:
            break
        threading.Thread(
            target=handle_client, args=(conn, addr, port, log_path), daemon=True
        ).start()


def main():
    ap = argparse.ArgumentParser(description="Honeypot de baixa interação (uso defensivo).")
    ap.add_argument("--ports", type=int, nargs="+", default=DEFAULT_PORTS,
                    help="Portas-isca (padrão: 2222 2323 8080).")
    ap.add_argument("--log", default="honeypot.jsonl",
                    help="Arquivo de log em JSON-lines (padrão: honeypot.jsonl).")
    args = ap.parse_args()

    print("Honeypot defensivo — só observa e registra. Ctrl+C para parar.\n")
    threads = []
    for port in args.ports:
        t = threading.Thread(target=listen_on, args=(port, args.log), daemon=True)
        t.start()
        threads.append(t)

    try:
        while True:
            for t in threads:
                t.join(timeout=1.0)
    except KeyboardInterrupt:
        print("\n[*] Encerrando honeypot. Veja os registros em:", args.log)


if __name__ == "__main__":
    main()
