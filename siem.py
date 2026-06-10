"""
O siem em si: lê os logs que você apontar, normaliza tudo em eventos, guarda no
banco e roda as regras de correlação. O que as regras acharem vira alerta no
terminal e também no alertas.jsonl.

Exemplos:
    python siem.py --auth /var/log/auth.log
    python siem.py --auth exemplos/auth.log --nginx exemplos/nginx_access.log --honeypot exemplos/honeypot.jsonl
"""

import argparse

import alertas
import banco
import coletor
import regras

BANCO_PADRAO = "siem.db"


def le_fontes(args):
    eventos = []
    if args.auth:
        eventos += coletor.le_arquivo(args.auth, coletor.evento_auth)
    if args.nginx:
        eventos += coletor.le_arquivo(args.nginx, coletor.evento_nginx)
    if args.honeypot:
        eventos += coletor.le_arquivo(args.honeypot, coletor.evento_honeypot)
    return eventos


def monta_argumentos():
    parser = argparse.ArgumentParser(description="Mini SIEM: lê logs, correlaciona e alerta.")
    parser.add_argument("--auth", help="caminho do auth.log do linux")
    parser.add_argument("--nginx", help="caminho do access log do nginx")
    parser.add_argument("--honeypot", help="caminho do tentativas.jsonl do honeypot")
    parser.add_argument("--banco", default=BANCO_PADRAO, help="arquivo sqlite do banco de eventos")
    parser.add_argument("--saida", default=alertas.ARQUIVO_PADRAO, help="onde gravar os alertas (jsonl)")
    return parser.parse_args()


def main():
    args = monta_argumentos()
    eventos = le_fontes(args)
    if not eventos:
        print("não li nenhum evento. confira os caminhos dos logs.")
        return

    conn = banco.abre(args.banco)
    novos = banco.salva_eventos(conn, eventos)
    print(f"{len(eventos)} eventos lidos, {novos} novos no banco.\n")

    achados = regras.roda_todas(banco.consulta(conn))
    alertas.imprime(achados)
    alertas.grava(achados, args.saida)
    conn.close()


if __name__ == "__main__":
    main()
