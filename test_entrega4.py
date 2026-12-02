import os
import unittest

import verificar as v

ANTES = v.carregar("antes")
DEPOIS = v.carregar("depois")


class TestReteste(unittest.TestCase):
    """Os mesmos testes: a versão ANTES deve falhar e a DEPOIS deve passar."""

    def test_antes_tem_as_4_falhas(self):
        for nome, teste in v.ACHADOS:
            with self.subTest(nome):
                self.assertFalse(teste("antes", ANTES))

    def test_depois_corrigiu_as_4_falhas(self):
        for nome, teste in v.ACHADOS:
            with self.subTest(nome):
                self.assertTrue(teste("depois", DEPOIS))


class TestAntes(unittest.TestCase):
    def test_admin_expoe_hashes_a_qualquer_pessoa(self):
        with v.servidor(ANTES) as porta:
            status, texto = v.chamar(porta, "GET", "/admin")
        self.assertEqual(status, 200)
        self.assertIn("senha_hash", texto)

    def test_hash_md5_tem_32_caracteres_hex(self):
        self.assertEqual(len(ANTES.hash_senha("qualquer")), 32)


class TestDepois(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = v.servidor(DEPOIS)
        cls.porta = cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)

    def _login(self, usuario, senha):
        return v.chamar(self.porta, "POST", "/login",
                        {"usuario": usuario, "senha": senha})

    def test_login_correto_devolve_token(self):
        status, texto = self._login("admin", "Admin#2026-demo")
        self.assertEqual(status, 200)
        self.assertIn("token", texto)

    def test_login_com_senha_errada(self):
        self.assertEqual(self._login("admin", "errada")[0], 401)

    def test_login_com_usuario_inexistente(self):
        self.assertEqual(self._login("zeca", "qualquer")[0], 401)

    def test_admin_sem_token_e_negado(self):
        self.assertEqual(v.chamar(self.porta, "GET", "/admin")[0], 401)

    def test_admin_com_token_adulterado_e_negado(self):
        token = DEPOIS.assinar("admin")[:-3] + "000"
        self.assertEqual(v.chamar(self.porta, "GET", "/admin", token=token)[0], 401)

    def test_usuario_comum_nao_acessa_admin(self):
        token = DEPOIS.assinar("ana")
        self.assertEqual(v.chamar(self.porta, "GET", "/admin", token=token)[0], 403)

    def test_admin_acessa_e_nao_recebe_hash(self):
        token = DEPOIS.assinar("admin")
        status, texto = v.chamar(self.porta, "GET", "/admin", token=token)
        self.assertEqual(status, 200)
        self.assertNotIn("senha_hash", texto)

    def test_relatorio_normal_funciona(self):
        status, texto = v.chamar(self.porta, "GET", "/relatorio?por=4")
        self.assertEqual(status, 200)
        self.assertIn("25", texto)

    def test_erro_devolve_mensagem_generica(self):
        status, texto = v.chamar(self.porta, "GET", "/relatorio?por=0")
        self.assertEqual(status, 500)
        self.assertIn("Erro interno", texto)
        self.assertNotIn("ZeroDivisionError", texto)


class TestSegredoESenha(unittest.TestCase):
    def test_recusa_iniciar_sem_segredo(self):
        antigo = os.environ.pop("APP_SECRET", None)
        try:
            with self.assertRaises(RuntimeError):
                DEPOIS.criar_servidor(0)
        finally:
            if antigo is not None:
                os.environ["APP_SECRET"] = antigo

    def test_recusa_segredo_curto(self):
        antigo = os.environ.get("APP_SECRET")
        os.environ["APP_SECRET"] = "curto"
        try:
            with self.assertRaises(RuntimeError):
                DEPOIS.criar_servidor(0)
        finally:
            os.environ["APP_SECRET"] = antigo

    def test_mesma_senha_gera_hashes_diferentes(self):
        self.assertNotEqual(DEPOIS.hash_senha("igual"), DEPOIS.hash_senha("igual"))

    def test_conferir_senha(self):
        h = DEPOIS.hash_senha("minha-senha")
        self.assertTrue(DEPOIS.conferir_senha("minha-senha", h))
        self.assertFalse(DEPOIS.conferir_senha("outra", h))
        self.assertFalse(DEPOIS.conferir_senha("x", "formato-invalido"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
