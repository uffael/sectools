#!/usr/bin/env python3
"""
rat_hunt.py — Triagem defensiva: procura sinais de RAT/backdoor na SUA máquina.

É SOMENTE LEITURA. Não mata processo, não apaga nada, não bloqueia rede.
Só coleta e destaca o que normalmente um analista olha primeiro ao
investigar acesso remoto indevido (resposta a incidente).

O que inspeciona (Linux; parte funciona em outros SO):
  1. Conexões de rede ativas e quem (qual processo) as mantém.
  2. Processos executando de locais suspeitos (/tmp, /dev/shm, /var/tmp...).
  3. Portas em LISTEN (um RAT costuma abrir uma ou ligar de volta p/ C2).
  4. Mecanismos de persistência comuns (cron, systemd, autostart, rc.local).

Como ler: isto gera PISTAS, não veredito. Toda linha marcada [SUSPEITO]
precisa de análise humana — pode ser falso positivo.

Uso:
  python3 rat_hunt.py
  python3 rat_hunt.py --json triagem.json

Dica: rode como root para enxergar todos os processos/conexões.
"""

import argparse
import datetime as dt
import glob
import ipaddress
import json
import os
import subprocess
import sys
import time
from collections import defaultdict

try:
    import psutil  # opcional; melhora muito a coleta
    HAVE_PSUTIL = True
except ImportError:
    HAVE_PSUTIL = False

SUSPECT_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/user/")
# Portas de C2 / RAT frequentemente vistas (NÃO é prova de nada; só pista).
SUSPECT_PORTS = {4444, 5555, 6666, 1337, 31337, 12345, 8081, 9001, 1234}


def section(title):
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


def collect_connections():
    """Conexões + dono. Usa psutil se tiver; senão cai para 'ss'."""
    rows = []
    if HAVE_PSUTIL:
        for c in psutil.net_connections(kind="inet"):
            if not c.raddr and c.status != "LISTEN":
                continue
            pname = ""
            if c.pid:
                try:
                    pname = psutil.Process(c.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pname = "?"
            rows.append({
                "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "",
                "status": c.status,
                "pid": c.pid,
                "proc": pname,
            })
    else:
        try:
            out = subprocess.run(
                ["ss", "-tunap"], capture_output=True, text=True, timeout=10
            ).stdout
            for line in out.splitlines()[1:]:
                rows.append({"raw": line.strip()})
        except (FileNotFoundError, subprocess.SubprocessError):
            rows.append({"raw": "(sem psutil e sem 'ss' — instale um dos dois)"})
    return rows


def flag_connections(rows):
    section("1) CONEXÕES DE REDE")
    flagged = []
    for r in rows:
        text = r.get("raw") or f"{r['laddr']} <-> {r['raddr']} [{r['status']}] {r['proc']}({r['pid']})"
        suspect = False
        blob = (r.get("raw") or f"{r.get('laddr','')} {r.get('raddr','')}")
        for p in SUSPECT_PORTS:
            if f":{p}" in blob:
                suspect = True
        if suspect:
            print(f"[SUSPEITO] {text}")
            flagged.append(r)
        else:
            print(f"           {text}")
    if not flagged:
        print("\n(nenhuma porta da lista de suspeitas apareceu — bom sinal, mas não conclusivo)")
    return flagged


def flag_processes():
    section("2) PROCESSOS EM LOCAIS SUSPEITOS")
    flagged = []
    if not HAVE_PSUTIL:
        print("(instale psutil para esta checagem: pip install psutil)")
        return flagged
    for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username"]):
        try:
            exe = p.info["exe"] or ""
            cmd = " ".join(p.info["cmdline"] or [])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        hit = exe.startswith(SUSPECT_DIRS)
        # heurísticas de reverse shell / download-and-exec
        bad = ("bash -i", "/dev/tcp/", "nc -e", "ncat -e", "mkfifo", "base64 -d",
               "curl http", "wget http", "python -c", "perl -e")
        hit_cmd = any(b in cmd for b in bad)
        if hit or hit_cmd:
            why = "exe em dir temporário" if hit else "cmdline suspeita"
            print(f"[SUSPEITO] pid={p.info['pid']} user={p.info['username']} "
                  f"exe={exe or '?'}\n           cmd={cmd[:160]}\n           motivo: {why}")
            flagged.append({"pid": p.info["pid"], "exe": exe, "cmd": cmd, "why": why})
    if not flagged:
        print("(nada rodando de /tmp, /dev/shm etc. com cmdline suspeita)")
    return flagged


def flag_listeners(conns):
    section("3) PORTAS EM LISTEN (serviços aceitando conexão)")
    listeners = [c for c in conns if c.get("status") == "LISTEN"]
    if not listeners and not HAVE_PSUTIL:
        print("(use psutil para listar LISTEN com dono do processo)")
        return
    for c in listeners:
        print(f"           {c['laddr']}  por {c['proc']}(pid {c['pid']})")
    if not listeners:
        print("(nenhum listener reportado)")


def _is_external(ip):
    """True se o IP for público (não loopback/privado/link-local)."""
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_multicast or addr.is_reserved)
    except ValueError:
        return False


def watch_beacons(duration, interval):
    """Amostra conexões de SAÍDA ao longo do tempo e sinaliza endpoints externos
    que reaparecem de forma persistente/regular — um dos padrões de beacon C2.

    Limitação honesta: isto observa a tabela de conexões, então pega bem
    conexões persistentes (C2 que mantém sessão aberta). Beacons muito curtos
    (conecta, fala, desconecta em <intervalo) podem escapar — para esses, use
    captura de pacotes (Zeek/Suricata) e analise regularidade de timing.
    """
    section(f"5) BEACON WATCH ({duration}s, amostra a cada {interval}s)")
    if not HAVE_PSUTIL:
        print("(requer psutil: pip install psutil)")
        return []
    samples = max(2, int(duration / interval))
    seen = defaultdict(lambda: {"count": 0, "proc": ""})
    for i in range(samples):
        this_sample = {}  # endpoint -> proc, dedup dentro da mesma amostra
        for c in psutil.net_connections(kind="inet"):
            if c.status == "ESTABLISHED" and c.raddr and _is_external(c.raddr.ip):
                key = f"{c.raddr.ip}:{c.raddr.port}"
                proc = this_sample.get(key, "")
                if not proc and c.pid:
                    try:
                        proc = psutil.Process(c.pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        proc = "?"
                this_sample[key] = proc
        for key, proc in this_sample.items():
            rec = seen[key]
            rec["count"] += 1  # +1 por AMOSTRA em que o endpoint apareceu
            if not rec["proc"]:
                rec["proc"] = proc
        print(f"    ...amostra {i + 1}/{samples}", end="\r", flush=True)
        if i < samples - 1:
            time.sleep(interval)
    print(" " * 40, end="\r")

    flagged = []
    threshold = max(2, samples // 2)
    for ep, rec in sorted(seen.items(), key=lambda kv: -kv[1]["count"]):
        persistent = rec["count"] >= threshold
        tag = "[SUSPEITO]" if persistent else "          "
        print(f"{tag} {ep}  visto {rec['count']}/{samples} amostras  proc={rec['proc']}")
        if persistent:
            flagged.append({"endpoint": ep, "count": rec["count"],
                            "samples": samples, "proc": rec["proc"]})
    if not seen:
        print("(nenhuma conexão de saída externa durante a janela)")
    else:
        print(f"\nEndpoints persistentes (>= {threshold}/{samples} amostras) merecem "
              "investigação: é o IP/porta esperado? o processo faz sentido?")
    return flagged


def check_persistence():
    section("4) PERSISTÊNCIA (onde malware costuma 'colar' pra sobreviver a reboot)")
    spots = {
        "crontab do root/usuário": ["/etc/crontab"],
        "cron.d / cron.*": glob.glob("/etc/cron.*/*"),
        "systemd (sistema)": glob.glob("/etc/systemd/system/*.service"),
        "systemd (usuário)": glob.glob(os.path.expanduser("~/.config/systemd/user/*.service")),
        "autostart XDG": glob.glob(os.path.expanduser("~/.config/autostart/*.desktop")),
        "rc.local": ["/etc/rc.local"],
        "perfis de shell": [os.path.expanduser(p) for p in
                            ("~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc")],
    }
    for label, paths in spots.items():
        existing = [p for p in paths if os.path.exists(p)]
        print(f"\n-- {label}: {len(existing)} arquivo(s)")
        for p in existing[:40]:
            try:
                mtime = dt.datetime.fromtimestamp(os.path.getmtime(p))
                print(f"     {mtime:%Y-%m-%d %H:%M}  {p}")
            except OSError:
                print(f"     (?)            {p}")
    print("\nDica: olhe arquivos com data de modificação recente/inesperada "
          "e entradas que chamam curl/wget/base64/nc.")


def main():
    ap = argparse.ArgumentParser(description="Triagem read-only de RAT/backdoor (defensivo).")
    ap.add_argument("--json", dest="json_out", help="Salva a coleta bruta em JSON.")
    ap.add_argument("--watch", type=int, metavar="SEG", default=0,
                    help="Observa conexões de saída por N segundos p/ detectar beacon C2.")
    ap.add_argument("--interval", type=float, default=5.0,
                    help="Intervalo entre amostras no modo --watch (padrão: 5s).")
    args = ap.parse_args()

    if os.name != "nt" and os.geteuid() != 0:
        print("[i] Rodando sem root: a visão fica parcial. Para completa: sudo python3 rat_hunt.py\n")

    print(f"Triagem iniciada em {dt.datetime.now():%Y-%m-%d %H:%M:%S}")
    print(f"psutil: {'disponível' if HAVE_PSUTIL else 'AUSENTE (recomendado: pip install psutil)'}")

    conns = collect_connections()
    fc = flag_connections(conns)
    fp = flag_processes()
    flag_listeners(conns)
    check_persistence()
    fb = watch_beacons(args.watch, args.interval) if args.watch > 0 else []

    section("RESUMO")
    print(f"Conexões sinalizadas: {len(fc)}")
    print(f"Processos sinalizados: {len(fp)}")
    if args.watch > 0:
        print(f"Beacons/endpoints persistentes: {len(fb)}")
    print("Lembre: pistas != prova. Investigue cada item manualmente antes de agir.")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"connections": conns, "flagged_procs": fp, "beacons": fb}, fh,
                      ensure_ascii=False, indent=2)
        print(f"\n[*] Coleta salva em {args.json_out}")


if __name__ == "__main__":
    main()
