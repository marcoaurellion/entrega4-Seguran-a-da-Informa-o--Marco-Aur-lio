"""Entrega 4 - Reteste automático: roda os mesmos testes na versão ANTES e DEPOIS.

Uso:  python verificar.py
"""
import contextlib
import importlib.util
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

# Segredo FALSO, só para o teste (a versão corrigida exige APP_SECRET).
os.environ.setdefault("APP_SECRET", "segredo-de-teste-somente-verificacao")


def carregar(nome):
    spec = importlib.util.spec_from_file_location(f"app_{nome}", f"{nome}/app.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


@contextlib.contextmanager
def servidor(modulo):
    srv = modulo.criar_servidor(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


def chamar(porta, metodo, caminho, corpo=None, token=None):
    cab = {"Content-Type": "application/json"}
    if token:
        cab["Authorization"] = f"Bearer {token}"
    dados = json.dumps(corpo).encode() if corpo is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{porta}{caminho}",
                                 data=dados, headers=cab, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


# Cada checagem devolve True quando a falha NÃO existe (ou seja, está corrigida).
def sem_segredo_no_codigo(nome, modulo):
    texto = Path(f"{nome}/app.py").read_text(encoding="utf-8")
    padrao = r'^(SECRET|SEGREDO|PASSWORD|TOKEN|API_KEY)\w*\s*=\s*["\'][^"\']+["\']'
    return re.search(padrao, texto, re.M | re.I) is None


def senha_com_hash_forte(nome, modulo):
    h = modulo.criar_banco().execute(
        "SELECT senha_hash FROM usuarios WHERE usuario = 'admin'").fetchone()[0]
    return h.startswith("pbkdf2_sha256$")


def admin_protegido(nome, modulo):
    with servidor(modulo) as porta:
        return chamar(porta, "GET", "/admin")[0] in (401, 403)


def erro_sem_stack_trace(nome, modulo):
    with servidor(modulo) as porta:
        _, texto = chamar(porta, "GET", "/relatorio?por=0")
    return "Traceback" not in texto and 'File "' not in texto


ACHADOS = [
    ("F2  Segredo escrito no código", sem_segredo_no_codigo),
    ("F3  Senha com MD5, sem salt", senha_com_hash_forte),
    ("F4  /admin sem controle de acesso", admin_protegido),
    ("F5  Erro expõe stack trace", erro_sem_stack_trace),
]


def main():
    modulos = {"antes": carregar("antes"), "depois": carregar("depois")}
    print(f"{'ACHADO':<36}{'ANTES':<10}{'DEPOIS':<10}")
    print("-" * 56)
    total = {"antes": 0, "depois": 0}
    for nome, teste in ACHADOS:
        linha = f"{nome:<36}"
        for versao in ("antes", "depois"):
            ok = teste(versao, modulos[versao])
            total[versao] += ok
            linha += f"{'OK' if ok else 'FALHA':<10}"
        print(linha)
    print("-" * 56)
    print("F1  Dependências: rode  python auditoria.py  (pip-audit)")
    print(f"\nResultado: ANTES {total['antes']}/{len(ACHADOS)} corrigidos"
          f" · DEPOIS {total['depois']}/{len(ACHADOS)} corrigidos")
    return 0 if total["depois"] == len(ACHADOS) else 1


if __name__ == "__main__":
    sys.exit(main())
