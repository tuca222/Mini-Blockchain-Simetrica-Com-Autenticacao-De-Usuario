"""
Módulo de Derivação de Chave Criptográfica
==========================================
Responsável por derivar chaves seguras a partir de senhas de usuário,
utilizando o algoritmo PBKDF2 com HMAC-SHA256.

Conceitos aplicados:
    - PBKDF2 (Password-Based Key Derivation Function 2)
    - Salt aleatório por usuário
    - Work factor intencional via número de iterações
"""

import hashlib
import os

# ─── Constantes ───────────────────────────────────────────────────────────────

ALGORITMO_HASH   = "sha256"
TAMANHO_CHAVE    = 32   # 256 bits → compatível com AES-256
TAMANHO_SALT     = 16   # 128 bits → suficiente para unicidade estatística
ITERACOES        = 600_000  # Recomendação OWASP 2024 para PBKDF2-SHA256

# ─── Funções ──────────────────────────────────────────────────────────────────

def gerar_salt() -> bytes:
    """
    Gera um salt aleatório criptograficamente seguro.

    O salt é único por usuário e garante que senhas iguais
    produzam chaves diferentes. Deve ser armazenado junto
    ao perfil do usuário (não é segredo).

    Retorna:
        bytes: Salt aleatório de 16 bytes (128 bits).
    """
    return os.urandom(TAMANHO_SALT)


def derivar_chave(senha: str, salt: bytes) -> bytes:
    """
    Deriva uma chave criptográfica de 256 bits a partir de uma senha.

    Aplica PBKDF2-HMAC-SHA256 com alto número de iterações para
    tornar ataques de força bruta computacionalmente inviáveis.

    Argumentos:
        senha: Senha em texto puro fornecida pelo usuário.
        salt:  Salt único do usuário (gerado no cadastro).

    Retorna:
        bytes: Chave derivada de 32 bytes (256 bits).
    """
    chave = hashlib.pbkdf2_hmac(
        hash_name=ALGORITMO_HASH,
        password=senha.encode("utf-8"),  # Converte para bytes
        salt=salt,
        iterations=ITERACOES,
        dklen=TAMANHO_CHAVE,
    )
    return chave
