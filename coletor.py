"""
Lê arquivos de log e transforma cada linha num "evento" padronizado: um
dicionário com quando aconteceu, de qual fonte veio, o tipo, o ip e o usuário
quando dá pra saber. O resto do siem trabalha só em cima desses eventos e nem
precisa saber de qual formato de log eles vieram.

Começo pelo auth.log do linux (as falhas e os acertos de ssh, e as falhas de
sudo). Linha que não casa com nada é ignorada sem drama: melhor pular uma linha
estranha do que derrubar a coleta inteira por causa dela.
"""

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
