"""
Lê arquivos de log e transforma cada linha num "evento" padronizado: um
dicionário com quando aconteceu, de qual fonte veio, o tipo, o ip e o usuário
quando dá pra saber. O resto do siem trabalha só em cima desses eventos e nem
precisa saber de qual formato de log eles vieram.

Hoje entende o auth.log do linux (falhas e acertos de ssh, e falhas de sudo), o
access log do nginx e o tentativas.jsonl que o meu honeypot cospe. Linha que
não casa com nada é ignorada sem drama: melhor pular uma linha estranha do que
derrubar a coleta inteira por causa dela.
"""

import json
import re
from datetime import datetime

# o syslog não escreve o ano na linha, só "Jun 15 20:14:01", então a gente
# completa com o ano de agora na hora de montar a data.
# TODO: isso erra na virada do ano (log de dezembro lido em janeiro pega o ano
# errado). pro uso de toda semana aqui não atrapalha.
MESES = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
FORMATO_DATA = "%Y-%m-%d %H:%M:%S"

RE_AUTH = re.compile(r"^(?P<mes>\w{3})\s+(?P<dia>\d{1,2})\s+(?P<hora>\d{2}:\d{2}:\d{2})\s+\S+\s+(?P<resto>.*)$")
RE_FALHA_SSH = re.compile(r"Failed password for (?:invalid user )?(?P<usuario>\S+) from (?P<ip>\S+)")
RE_OK_SSH = re.compile(r"Accepted password for (?P<usuario>\S+) from (?P<ip>\S+)")
RE_SUDO_USER = re.compile(r"(?:user=|logname=)(?P<usuario>\S+)")

# nginx no formato "combined": ip - - [data] "METODO /caminho HTTP/x" status ...
RE_NGINX = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<data>[^\]]+)\] "(?P<metodo>[A-Z]+) (?P<caminho>\S+)[^"]*" (?P<status>\d{3})'
)


def _data_syslog(mes, dia, hora):
    ano = datetime.now().year
    quando = datetime(ano, MESES[mes], int(dia), int(hora[:2]), int(hora[3:5]), int(hora[6:8]))
    return quando.strftime(FORMATO_DATA)


def evento_auth(linha):
    m = RE_AUTH.match(linha)
    if not m:
        return None
    quando = _data_syslog(m.group("mes"), m.group("dia"), m.group("hora"))
    resto = m.group("resto")

    achou = RE_FALHA_SSH.search(resto)
    if achou:
        return {"quando": quando, "fonte": "auth", "tipo": "login_falho",
                "ip": achou.group("ip"), "usuario": achou.group("usuario"), "detalhe": "ssh"}

    achou = RE_OK_SSH.search(resto)
    if achou:
        return {"quando": quando, "fonte": "auth", "tipo": "login_ok",
                "ip": achou.group("ip"), "usuario": achou.group("usuario"), "detalhe": "ssh"}

    if "sudo:" in resto and "authentication failure" in resto:
        u = RE_SUDO_USER.search(resto)
        return {"quando": quando, "fonte": "auth", "tipo": "sudo_falho",
                "ip": None, "usuario": u.group("usuario") if u else None, "detalhe": "sudo"}

    return None


def evento_nginx(linha):
    m = RE_NGINX.match(linha)
    if not m:
        return None
    # a data vem tipo "15/Jun/2026:20:14:01 -0300"; pego só até os segundos.
    try:
        bruto = m.group("data").split()[0]
        quando = datetime.strptime(bruto, "%d/%b/%Y:%H:%M:%S").strftime(FORMATO_DATA)
    except ValueError:
        quando = ""  # data zoada não é motivo pra perder o evento
    status = int(m.group("status"))
    return {"quando": quando, "fonte": "nginx", "tipo": "http",
            "ip": m.group("ip"), "usuario": None,
            "detalhe": f'{status} {m.group("caminho")}',
            "status": status, "caminho": m.group("caminho")}


def evento_honeypot(linha):
    # o honeypot grava uma linha json por tentativa (aquele tentativas.jsonl).
    try:
        dados = json.loads(linha)
    except ValueError:
        return None
    return {"quando": dados.get("quando", ""), "fonte": "honeypot", "tipo": "tentativa",
            "ip": dados.get("ip"), "usuario": dados.get("usuario"),
            "detalhe": f'{dados.get("servico", "?")} login={dados.get("usuario")!r}'}


def le_arquivo(caminho, parser):
    # passa cada linha pelo parser e junta o que virou evento. erro de leitura
    # não derruba nada: devolve o que deu pra ler até ali.
    eventos = []
    try:
        with open(caminho, encoding="utf-8", errors="ignore") as f:
            for linha in f:
                linha = linha.strip()
                if not linha:
                    continue
                ev = parser(linha)
                if ev:
                    eventos.append(ev)
    except OSError as erro:
        print(f"[coletor] não consegui ler {caminho}: {erro}")
    return eventos


if __name__ == "__main__":
    # rodar direto num arquivo pra ver os eventos que saem - útil pra debugar.
    import sys
    for evento in le_arquivo(sys.argv[1], evento_auth):
        print(evento)
