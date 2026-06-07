"""
Mostra os alertas no terminal e guarda uma cópia em jsonl pra você revisar
depois ou jogar num outro script. Sem cor nem firula - texto puro que dá pra
ler num ssh.
"""

import json

# peso de cada severidade, só pra ordenar o pior primeiro.
PESO = {"alta": 0, "media": 1, "baixa": 2}

ARQUIVO_PADRAO = "alertas.jsonl"


def ordena(alertas):
    return sorted(alertas, key=lambda a: PESO.get(a.get("severidade"), 9))


def imprime(alertas):
    if not alertas:
        print("nenhum alerta. ou tá tudo quieto, ou ninguém te achou ainda.")
        return
    print(f"{len(alertas)} alerta(s):\n")
    for a in ordena(alertas):
        ip = a.get("ip") or "-"
        print(f"[{a['severidade'].upper()}] {a['regra']}  ip={ip}  quando={a.get('quando')}")
        print(f"    {a['resumo']}")


def grava(alertas, caminho=ARQUIVO_PADRAO):
    if not alertas:
        return
    try:
        with open(caminho, "a", encoding="utf-8") as f:
            for a in ordena(alertas):
                f.write(json.dumps(a, ensure_ascii=False) + "\n")
    except OSError as erro:
        print("[alertas] não consegui gravar o arquivo:", erro)
