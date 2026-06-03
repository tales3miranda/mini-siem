"""
O banco de eventos do siem, em sqlite. Guarda cada evento que o coletor
normaliza pra que as regras rodem em cima do histórico, e não só do arquivo da
vez.

Cada evento ganha uma "chave" (um hash do conteúdo) e essa coluna é UNIQUE,
então se você reprocessar o mesmo log duas vezes ele não duplica nem te alerta
de novo da mesma coisa. É o mínimo pra um siem não virar máquina de alerta
repetido toda vez que roda.
"""

import hashlib
import json
import sqlite3

CRIA_TABELA = """
CREATE TABLE IF NOT EXISTS eventos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chave TEXT UNIQUE,
    quando TEXT,
    fonte TEXT,
    tipo TEXT,
    ip TEXT,
    dados TEXT
)
"""


def abre(caminho):
    conn = sqlite3.connect(caminho)
    conn.execute(CRIA_TABELA)
    conn.commit()
    return conn


def _chave(evento):
    # o que faz um evento ser "o mesmo": quando, fonte, tipo, ip e o detalhe.
    bruto = "|".join(str(evento.get(c, "")) for c in ("quando", "fonte", "tipo", "ip", "detalhe"))
    return hashlib.sha1(bruto.encode("utf-8")).hexdigest()


def salva_eventos(conn, eventos):
    # devolve quantos eram novos de verdade - os repetidos o sqlite ignora
    # sozinho por causa do UNIQUE na chave.
    novos = 0
    for ev in eventos:
        cur = conn.execute(
            "INSERT OR IGNORE INTO eventos (chave, quando, fonte, tipo, ip, dados) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (_chave(ev), ev.get("quando"), ev.get("fonte"), ev.get("tipo"), ev.get("ip"),
             json.dumps(ev, ensure_ascii=False)),
        )
        novos += cur.rowcount
    conn.commit()
    return novos


def consulta(conn, tipo=None, fonte=None):
    # devolve os eventos guardados (já em ordem de tempo) de volta como dicts.
    sql = "SELECT dados FROM eventos"
    filtros = []
    args = []
    if tipo:
        filtros.append("tipo = ?")
        args.append(tipo)
    if fonte:
        filtros.append("fonte = ?")
        args.append(fonte)
    if filtros:
        sql += " WHERE " + " AND ".join(filtros)
    sql += " ORDER BY quando"
    return [json.loads(linha[0]) for linha in conn.execute(sql, args).fetchall()]
