# Entrega 4 — Auditoria e correção de vulnerabilidades

Projeto Integrador · Segurança Aplicada ao Desenvolvimento · UNIT
Ciclo aplicado: **Evidência → Risco → Correção → Reteste**.

> A pasta `antes/` tem uma aplicação com falhas **de propósito**, só para estudo.
> Ela escuta apenas em 127.0.0.1 e usa dados fictícios. Não use em produção.

## 1. Problema e objetivo
Uma aplicação será publicada e precisa de revisão de segurança. Objetivo: auditar
dependências, segredos, autenticação, criptografia e exposição; mapear os achados
(OWASP Top 10, ASVS, ISO 27002); **corrigir** e **retestar**.

## 2. Ambiente
Python 3.12 · `pip-audit` (dependências) · `bandit` (análise estática) · `unittest`.
A aplicação usa só a biblioteca padrão do Python; o `requirements.txt` declara as
dependências do projeto, que o `pip-audit` analisa.

## 3. Achados, correções e referências
| # | Achado (antes) | Risco | Referência | Correção (depois) |
|---|---|---|---|---|
| F1 | Dependências antigas e vulneráveis | Alto | A03 · ASVS 15.2.1 · ISO 8.8 | Atualizar `requirements.txt` |
| F2 | Segredo escrito no código | Alto | A02 · ASVS 13.3.1 · ISO 5.17, 8.28 | Ler `APP_SECRET` do ambiente |
| F3 | Senha com MD5, sem salt | Alto | A04 · ASVS 11.4.1, 11.4.2 · ISO 8.24 | PBKDF2-SHA256, 600 mil it., salt |
| F4 | `/admin` aberto e devolve hashes | Alto | A01 · ASVS V8 · ISO 8.3, 8.5 | Exigir login + papel admin |
| F5 | Erro devolve stack trace | Médio | A10 · ASVS 16.5.1 · ISO 8.28 | Mensagem genérica + log interno |

## 4. Execução
```bash
pip install pip-audit bandit
python verificar.py          # reteste automático ANTES x DEPOIS
python test_entrega4.py      # 17 testes
python auditoria.py          # pip-audit e bandit (antes e depois)
```
Para subir uma versão (opcional): `python antes/app.py` ou, na corrigida,
defina antes `APP_SECRET` (PowerShell: `$env:APP_SECRET="uma-frase-longa-de-16-ou-mais"`)
e rode `python depois/app.py`.

## 5. Limites e melhorias
| Limite | Melhoria |
|---|---|
| Aplicação pequena e criada para o estudo | Auditar uma aplicação real |
| Segredo via variável de ambiente | Cofre de segredos (Vault, KMS) |
| Token simples assinado com HMAC, sem expiração | JWT/sessão com expiração e revogação |
| Sem limite de tentativas de login | Limitar tentativas e usar MFA |
| Sem HTTPS (servidor local) | TLS 1.2/1.3 em produção |

## 6. Referências
- pip-audit (github.com/pypa/pip-audit) · Bandit (bandit.readthedocs.io)
- OWASP Top 10:2025 · OWASP ASVS 5.0 · ISO/IEC 27001 e 27002:2022
- Material da aula (Profa. Ana Carla do Nascimento Santos)
