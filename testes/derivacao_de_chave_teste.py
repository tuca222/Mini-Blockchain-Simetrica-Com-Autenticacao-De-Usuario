"""Teste rápido do módulo de derivação de chave."""

from derivacao_de_chave import gerar_salt, derivar_chave

# Gera salt único para o usuário
salt = gerar_salt()

# Deriva a chave
chave = derivar_chave("minha_senha_teste", salt)

print(f"Salt  (hex): {salt.hex()}")
print(f"Chave (hex): {chave.hex()}")
print(f"Tamanho da chave: {len(chave)} bytes ({len(chave) * 8} bits)")

# Garante que o mesmo salt + senha sempre produz a mesma chave
chave_repetida = derivar_chave("minha_senha_teste", salt)
print(f"\nDerivaçao determinística: {chave == chave_repetida}")

# Garante que salts diferentes produzem chaves diferentes
salt_diferente = gerar_salt()
chave_diferente = derivar_chave("minha_senha_teste", salt_diferente)
print(f"Salts diferentes → chaves diferentes: {chave != chave_diferente}")