"""APLICAÇÃO COM FALHAS DE PROPÓSITO (somente para estudo). NÃO use em produção.

Escuta só em 127.0.0.1 e usa apenas dados fictícios.
Rotas: POST /login · GET /admin · GET /relatorio?por=N
"""
import hashlib
import hmac
import json
import sqlite3
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
SECRET_KEY = "chave-super-secreta-123"      # FALHA 2: segredo escrito no código


def hash_senha(senha):                       # FALHA 3: MD5 (rápido e sem salt)
    return hashlib.md5(senha.encode()).hexdigest()


def criar_banco():
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.execute("CREATE TABLE usuarios (usuario TEXT PRIMARY KEY, "
                "senha_hash TEXT, papel TEXT)")
    for usuario, senha, papel in [("admin", "Admin#2026-demo", "admin"),
                                  ("ana", "ana-senha-demo", "usuario")]:
        con.execute("INSERT INTO usuarios VALUES (?, ?, ?)",
                    (usuario, hash_senha(senha), papel))
    con.commit()
    return con


def assinar(usuario):
    mac = hmac.new(SECRET_KEY.encode(), usuario.encode(), "sha256").hexdigest()
    return f"{usuario}.{mac}"


class Handler(BaseHTTPRequestHandler):
    banco = None

    def _enviar(self, status, dados):
        corpo = json.dumps(dados, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def log_message(self, *args):
        pass

    def do_GET(self):
        try:
            rota = urlparse(self.path)
            if rota.path == "/admin":
                # FALHA 4: qualquer pessoa acessa, e ainda recebe os hashes
                linhas = self.banco.execute(
                    "SELECT usuario, senha_hash, papel FROM usuarios").fetchall()
                self._enviar(200, [{"usuario": u, "senha_hash": h, "papel": p}
                                   for u, h, p in linhas])
            elif rota.path == "/relatorio":
                por = int(parse_qs(rota.query).get("por", ["1"])[0])
                self._enviar(200, {"resultado": 100 / por})
            else:
                self._enviar(404, {"erro": "Não encontrado."})
        except Exception:
            # FALHA 5: devolve o stack trace completo para quem fez a requisição
            self._enviar(500, {"erro": traceback.format_exc()})

    def do_POST(self):
        try:
            if urlparse(self.path).path != "/login":
                return self._enviar(404, {"erro": "Não encontrado."})
            tam = int(self.headers.get("Content-Length", 0))
            dados = json.loads(self.rfile.read(tam) or b"{}")
            linha = self.banco.execute(
                "SELECT senha_hash FROM usuarios WHERE usuario = ?",
                (dados.get("usuario"),)).fetchone()
            if linha and linha[0] == hash_senha(dados.get("senha", "")):
                return self._enviar(200, {"token": assinar(dados["usuario"])})
            self._enviar(401, {"erro": "Usuário ou senha inválidos."})
        except Exception:
            self._enviar(500, {"erro": traceback.format_exc()})


def criar_servidor(porta=0):
    classe = type("H", (Handler,), {"banco": criar_banco()})
    return ThreadingHTTPServer((HOST, porta), classe)


if __name__ == "__main__":
    srv = criar_servidor(8000)
    print(f"Aplicação (ANTES) em http://{HOST}:8000  - Ctrl+C para parar")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
