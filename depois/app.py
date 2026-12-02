"""Versão CORRIGIDA da aplicação (Entrega 4).

Escuta só em 127.0.0.1 e usa apenas dados fictícios.
Rotas: POST /login · GET /admin · GET /relatorio?por=N
Antes de iniciar, defina a variável de ambiente APP_SECRET (mín. 16 caracteres).
"""
import hashlib
import hmac
import json
import logging
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
ITERACOES = 600_000
SEGREDO = None
log = logging.getLogger("app")


def carregar_segredo():
    """CORREÇÃO 2: o segredo vem do ambiente, nunca do código."""
    segredo = os.environ.get("APP_SECRET", "")
    if len(segredo) < 16:
        raise RuntimeError("Defina a variável de ambiente APP_SECRET "
                           "(mínimo de 16 caracteres).")
    return segredo


def hash_senha(senha):
    """CORREÇÃO 3: PBKDF2-HMAC-SHA256, 600 mil iterações e salt aleatório."""
    salt = os.urandom(16)
    h = hashlib.pbkdf2_hmac("sha256", senha.encode(), salt, ITERACOES)
    return f"pbkdf2_sha256${ITERACOES}${salt.hex()}${h.hex()}"


def conferir_senha(senha, guardado):
    try:
        _, iteracoes, salt, esperado = guardado.split("$")
        novo = hashlib.pbkdf2_hmac("sha256", senha.encode(),
                                   bytes.fromhex(salt), int(iteracoes))
    except ValueError:
        return False
    return hmac.compare_digest(novo.hex(), esperado)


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
    mac = hmac.new(SEGREDO.encode(), usuario.encode(), "sha256").hexdigest()
    return f"{usuario}.{mac}"


def usuario_do_token(token):
    usuario, _, mac = token.rpartition(".")
    esperado = hmac.new(SEGREDO.encode(), usuario.encode(), "sha256").hexdigest()
    return usuario if usuario and hmac.compare_digest(mac, esperado) else None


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

    def _usuario_logado(self):
        auth = self.headers.get("Authorization", "")
        return usuario_do_token(auth[7:]) if auth.startswith("Bearer ") else None

    def do_GET(self):
        try:
            rota = urlparse(self.path)
            if rota.path == "/admin":
                # CORREÇÃO 4: exige login e papel de administrador
                usuario = self._usuario_logado()
                if usuario is None:
                    return self._enviar(401, {"erro": "Não autenticado."})
                papel = self.banco.execute(
                    "SELECT papel FROM usuarios WHERE usuario = ?",
                    (usuario,)).fetchone()
                if not papel or papel[0] != "admin":
                    return self._enviar(403, {"erro": "Acesso negado."})
                linhas = self.banco.execute(
                    "SELECT usuario, papel FROM usuarios").fetchall()
                self._enviar(200, [{"usuario": u, "papel": p} for u, p in linhas])
            elif rota.path == "/relatorio":
                por = int(parse_qs(rota.query).get("por", ["1"])[0])
                self._enviar(200, {"resultado": 100 / por})
            else:
                self._enviar(404, {"erro": "Não encontrado."})
        except Exception:
            # CORREÇÃO 5: o detalhe vai para o log; o cliente vê só uma mensagem genérica
            log.exception("Erro ao tratar %s", self.path)
            self._enviar(500, {"erro": "Erro interno. Tente novamente mais tarde."})

    def do_POST(self):
        try:
            if urlparse(self.path).path != "/login":
                return self._enviar(404, {"erro": "Não encontrado."})
            tam = int(self.headers.get("Content-Length", 0))
            dados = json.loads(self.rfile.read(tam) or b"{}")
            linha = self.banco.execute(
                "SELECT senha_hash FROM usuarios WHERE usuario = ?",
                (dados.get("usuario"),)).fetchone()
            if linha and conferir_senha(dados.get("senha", ""), linha[0]):
                return self._enviar(200, {"token": assinar(dados["usuario"])})
            self._enviar(401, {"erro": "Usuário ou senha inválidos."})
        except Exception:
            log.exception("Erro ao tratar %s", self.path)
            self._enviar(500, {"erro": "Erro interno. Tente novamente mais tarde."})


def criar_servidor(porta=0):
    global SEGREDO
    SEGREDO = carregar_segredo()
    if not log.handlers:
        manipulador = logging.FileHandler("erros.log", encoding="utf-8")
        log.addHandler(manipulador)
        log.setLevel(logging.ERROR)
        log.propagate = False
    classe = type("H", (Handler,), {"banco": criar_banco()})
    return ThreadingHTTPServer((HOST, porta), classe)


if __name__ == "__main__":
    srv = criar_servidor(8000)
    print(f"Aplicação (DEPOIS) em http://{HOST}:8000  - Ctrl+C para parar")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
