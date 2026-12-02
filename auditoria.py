"""Entrega 4 - Roda as ferramentas de auditoria (pip-audit e bandit).

Antes:  pip install pip-audit bandit
Uso:    python auditoria.py
Salva os resultados em evidencias/.
"""
import subprocess
import sys
from pathlib import Path

PASTA = Path("evidencias")


def rodar(titulo, comando, arquivo):
    print(f"\n=== {titulo} ===")
    print("  comando:", " ".join(comando))
    try:
        r = subprocess.run(comando, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"  erro ao executar: {e}")
        return
    saida = (r.stdout or "") + (r.stderr or "")
    if "No module named" in saida:
        print("  Ferramenta não instalada. Rode:  pip install pip-audit bandit")
        return
    print(saida.strip())
    (PASTA / arquivo).write_text(saida, encoding="utf-8")


def main():
    PASTA.mkdir(exist_ok=True)
    py = sys.executable
    for versao in ("antes", "depois"):
        rodar(f"pip-audit ({versao}): dependências vulneráveis",
              [py, "-m", "pip_audit", "-r", f"{versao}/requirements.txt",
               "--progress-spinner", "off"],
              f"pip_audit_{versao}.txt")
        rodar(f"bandit ({versao}): análise estática do código",
              [py, "-m", "bandit", "-q", "-r", f"{versao}/app.py"],
              f"bandit_{versao}.txt")
    print("\nResultados salvos em evidencias/")


if __name__ == "__main__":
    main()
