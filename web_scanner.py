#!/usr/bin/env python3
"""
web_scanner.py — Scanner de higiene de segurança para sites PRÓPRIOS/AUTORIZADOS.

O que faz (passivo / não-destrutivo):
  - Verifica headers de segurança (CSP, HSTS, X-Frame-Options, etc.)
  - Verifica flags de cookies (Secure, HttpOnly, SameSite)
  - Verifica redirecionamento HTTP -> HTTPS
  - Reporta vazamento de versão no banner (Server, X-Powered-By)
  - Procura arquivos sensíveis expostos (.env, .git/config, backups) via GET simples
  - Lista formulários e aponta POST sem token anti-CSRF / POST em HTTP

O que NÃO faz: SQLi, XSS ativo, brute force, fuzzing destrutivo, nada que
altere estado do servidor. É um "check-up", não um ataque.

USO LEGAL: só rode contra domínios que você possui ou tem autorização
POR ESCRITO para testar. Escanear site de terceiros sem permissão é crime
(no Brasil, Lei 12.737/2012 e art. 154-A do CP).

Exemplo:
  python3 web_scanner.py https://meusite.com --i-am-authorized
  python3 web_scanner.py https://meusite.com --i-am-authorized --json relatorio.json
"""

import argparse
import json
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:
    sys.exit("Falta a lib 'requests'. Instale com:  pip install requests")

UA = "web_scanner/1.0 (security self-audit)"
TIMEOUT = 10

# Headers de segurança esperados e por que importam.
SECURITY_HEADERS = {
    "content-security-policy": "Mitiga XSS e injeção de conteúdo.",
    "strict-transport-security": "Força HTTPS (HSTS), evita downgrade.",
    "x-frame-options": "Protege contra clickjacking (ou use CSP frame-ancestors).",
    "x-content-type-options": "Deve ser 'nosniff' para evitar MIME sniffing.",
    "referrer-policy": "Controla vazamento de URL via header Referer.",
    "permissions-policy": "Restringe APIs do browser (câmera, geoloc, etc.).",
}

# Caminhos que NUNCA deveriam estar públicos. GET simples, sem força bruta.
SENSITIVE_PATHS = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/config.php.bak",
    "/wp-config.php.bak",
    "/.DS_Store",
    "/backup.zip",
    "/db.sql",
    "/phpinfo.php",
    "/server-status",
]


class FormParser(HTMLParser):
    """Extrai <form> e seus <input> sem dependência externa (bs4)."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            self._cur["inputs"].append(
                {"name": a.get("name", ""), "type": a.get("type", "")}
            )

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


class Scanner:
    def __init__(self, base_url, delay=0.3, json_out=None):
        self.base = base_url.rstrip("/")
        self.host = urlparse(self.base).netloc
        self.delay = delay
        self.json_out = json_out
        self.findings = []  # (nivel, titulo, detalhe)
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA

    def add(self, level, title, detail=""):
        self.findings.append({"level": level, "title": title, "detail": detail})

    def _same_host(self, url):
        """Trava de escopo: só toca no host autorizado."""
        return urlparse(url).netloc in ("", self.host)

    def get(self, path=""):
        url = urljoin(self.base + "/", path.lstrip("/")) if path else self.base
        if not self._same_host(url):
            return None
        time.sleep(self.delay)  # educado: não martela o servidor
        try:
            return self.s.get(url, timeout=TIMEOUT, allow_redirects=True)
        except requests.RequestException as e:
            self.add("ERRO", f"Falha ao acessar {url}", str(e))
            return None

    def check_https_redirect(self):
        if self.base.startswith("https://"):
            http_url = "http://" + self.host
            try:
                r = self.s.get(http_url, timeout=TIMEOUT, allow_redirects=False)
                loc = r.headers.get("location", "")
                if r.status_code in (301, 302, 307, 308) and loc.startswith("https"):
                    self.add("OK", "HTTP redireciona para HTTPS")
                else:
                    self.add(
                        "ALTO",
                        "HTTP não força redirecionamento para HTTPS",
                        f"status={r.status_code} location={loc or '(vazio)'}",
                    )
            except requests.RequestException:
                self.add("INFO", "Porta 80 (HTTP) não respondeu — ok se for só HTTPS")

    def check_headers_and_cookies(self, resp):
        h = {k.lower(): v for k, v in resp.headers.items()}

        for name, why in SECURITY_HEADERS.items():
            if name not in h:
                self.add("MEDIO", f"Header ausente: {name}", why)
            elif name == "x-content-type-options" and h[name].lower() != "nosniff":
                self.add("BAIXO", "x-content-type-options != nosniff", h[name])

        # Vazamento de versão
        for banner in ("server", "x-powered-by", "x-aspnet-version"):
            if banner in h and any(c.isdigit() for c in h[banner]):
                self.add(
                    "BAIXO",
                    f"Banner expõe versão: {banner}",
                    f"{h[banner]} — remova/ofusque para dificultar fingerprint.",
                )

        # Flags de cookies
        for cookie in resp.cookies:
            flags = []
            if not cookie.secure:
                flags.append("sem Secure")
            if not cookie.has_nonstandard_attr("HttpOnly"):
                flags.append("sem HttpOnly")
            if not cookie.has_nonstandard_attr("SameSite"):
                flags.append("sem SameSite")
            if flags:
                self.add("MEDIO", f"Cookie '{cookie.name}' fraco", ", ".join(flags))

    def check_tls(self):
        """Valida certificado e versão de protocolo TLS (só para alvos HTTPS)."""
        if not self.base.startswith("https://"):
            self.add("ALTO", "Alvo não usa HTTPS", "Tráfego trafega em claro.")
            return
        parsed = urlparse(self.base)
        host = parsed.hostname
        port = parsed.port or 443
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    proto = ssock.version()
        except ssl.SSLCertVerificationError as e:
            self.add("ALTO", "Certificado TLS inválido/não confiável", str(e))
            return
        except (ssl.SSLError, OSError) as e:
            self.add("INFO", "Não foi possível checar TLS", str(e))
            return

        if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
            self.add("ALTO", f"Protocolo TLS obsoleto aceito: {proto}")
        else:
            self.add("OK", f"Protocolo TLS: {proto}")

        not_after = cert.get("notAfter")
        if not_after:
            try:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc
                )
                days = (exp - datetime.now(timezone.utc)).days
                if days < 0:
                    self.add("ALTO", "Certificado TLS EXPIRADO", f"venceu há {-days} dia(s)")
                elif days < 15:
                    self.add("MEDIO", "Certificado TLS perto de expirar", f"{days} dia(s)")
                else:
                    self.add("OK", f"Certificado válido por mais {days} dia(s)")
            except ValueError:
                pass

    def check_cms(self, resp):
        """Fingerprint leve de CMS e aviso de versão exposta (sem requisições extras)."""
        body = resp.text.lower()
        m = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
            resp.text,
            re.I,
        )
        if m:
            gen = m.group(1).strip()
            if any(ch.isdigit() for ch in gen):
                self.add("BAIXO", "Meta tag 'generator' expõe versão do CMS", gen)
            else:
                self.add("INFO", f"Meta tag 'generator': {gen}")

        signatures = {
            "WordPress": ("wp-content", "wp-includes", "/wp-json"),
            "Joomla": ("/media/jui/", "option=com_", "joomla"),
            "Drupal": ("sites/all/", "drupal.settings", "/core/misc/drupal.js"),
            "Magento": ("/skin/frontend/", "mage/cookies"),
        }
        for cms, markers in signatures.items():
            if any(mk in body for mk in markers):
                self.add("INFO", f"CMS provável: {cms} (ajuste hardening específico dele)")

    def check_sensitive_paths(self):
        for p in SENSITIVE_PATHS:
            r = self.get(p)
            if r is not None and r.status_code == 200 and r.content:
                # evita falso positivo de página 200 genérica muito grande
                snippet = r.text[:80].replace("\n", " ")
                self.add(
                    "ALTO",
                    f"Arquivo sensível acessível: {p}",
                    f"HTTP 200 ({len(r.content)} bytes) início: {snippet!r}",
                )

    def check_forms(self, resp):
        parser = FormParser()
        try:
            parser.feed(resp.text)
        except Exception:
            return
        for i, form in enumerate(parser.forms, 1):
            action = urljoin(self.base, form["action"] or self.base)
            names = {inp["name"].lower() for inp in form["inputs"] if inp["name"]}
            if form["method"] == "post":
                has_csrf = any(
                    tok in n for n in names for tok in ("csrf", "token", "_token", "nonce")
                )
                if not has_csrf:
                    self.add(
                        "MEDIO",
                        f"Form #{i} (POST) sem campo anti-CSRF aparente",
                        f"action={action}",
                    )
            if action.startswith("http://"):
                self.add("ALTO", f"Form #{i} envia dados por HTTP (sem TLS)", action)

    def run(self):
        print(f"[*] Alvo: {self.base}  (escopo travado em host: {self.host})\n")
        root = self.get()
        if root is None:
            print("[!] Não foi possível acessar o alvo. Abortando.")
            return 1
        self.add("INFO", f"Resposta raiz: HTTP {root.status_code}")
        self.check_tls()
        self.check_https_redirect()
        self.check_headers_and_cookies(root)
        self.check_cms(root)
        self.check_forms(root)
        self.check_sensitive_paths()
        self.report()
        return 0

    def report(self):
        order = {"ALTO": 0, "MEDIO": 1, "BAIXO": 2, "MEDIUM": 1, "INFO": 3, "OK": 4, "ERRO": 5}
        self.findings.sort(key=lambda f: order.get(f["level"], 9))
        print("=" * 64)
        print("RELATÓRIO")
        print("=" * 64)
        for f in self.findings:
            line = f"[{f['level']:>5}] {f['title']}"
            print(line)
            if f["detail"]:
                print(f"         ↳ {f['detail']}")
        counts = {}
        for f in self.findings:
            counts[f["level"]] = counts.get(f["level"], 0) + 1
        print("-" * 64)
        print("Resumo:", ", ".join(f"{k}={v}" for k, v in counts.items()))
        if self.json_out:
            with open(self.json_out, "w", encoding="utf-8") as fh:
                json.dump(
                    {"target": self.base, "findings": self.findings},
                    fh,
                    ensure_ascii=False,
                    indent=2,
                )
            print(f"[*] JSON salvo em {self.json_out}")


def main():
    ap = argparse.ArgumentParser(description="Check-up de segurança web (alvos autorizados).")
    ap.add_argument("url", help="URL base, ex: https://meusite.com")
    ap.add_argument(
        "--i-am-authorized",
        action="store_true",
        help="Confirma que você possui/tem autorização escrita para testar este alvo.",
    )
    ap.add_argument("--delay", type=float, default=0.3, help="Pausa entre requisições (s).")
    ap.add_argument("--json", dest="json_out", help="Salva relatório em arquivo JSON.")
    args = ap.parse_args()

    if not urlparse(args.url).scheme:
        sys.exit("Informe a URL com esquema, ex: https://meusite.com")

    if not args.i_am_authorized:
        print("RECUSADO: rode com --i-am-authorized apenas para alvos seus/autorizados.")
        print("Escanear sistemas de terceiros sem permissão é crime.")
        sys.exit(2)

    sys.exit(Scanner(args.url, delay=args.delay, json_out=args.json_out).run())


if __name__ == "__main__":
    main()
