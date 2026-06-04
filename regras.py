"""
As regras de correlação do siem. Cada regra olha a lista de eventos e devolve
zero ou mais alertas. A pegada é a mesma do detector de url: limiar simples e
explicável, nada de caixa-preta - você lê a regra e entende por que o alerta
saiu.

Os limiares ficam todos aqui no topo, juntos, pra ser fácil de afrouxar ou
apertar sem caçar número no meio do código.
"""

from datetime import datetime

FORMATO_DATA = "%Y-%m-%d %H:%M:%S"

# quantas falhas de senha do mesmo ip, dentro de quantos segundos, pra eu já
# chamar de força bruta.
FALHAS_SSH = 5
JANELA_SSH = 120


def _quando(evento):
    try:
        return datetime.strptime(evento["quando"], FORMATO_DATA)
    except (ValueError, KeyError):
        return None


def _por_ip(eventos):
    grupos = {}
    for ev in eventos:
        grupos.setdefault(ev.get("ip"), []).append(ev)
    return grupos


def _rajada(momentos, quantos, janela):
    # True se houver 'quantos' momentos dentro de uma janela deslizante de
    # 'janela' segundos. os momentos já chegam ordenados.
    if len(momentos) < quantos:
        return False
    for i in range(len(momentos) - quantos + 1):
        if (momentos[i + quantos - 1] - momentos[i]).total_seconds() <= janela:
            return True
    return False


def forca_bruta_ssh(eventos):
    alertas = []
    falhas = [e for e in eventos if e.get("tipo") == "login_falho"]
    for ip, lista in _por_ip(falhas).items():
        momentos = sorted(m for m in (_quando(e) for e in lista) if m)
        if _rajada(momentos, FALHAS_SSH, JANELA_SSH):
            usuarios = sorted({e.get("usuario") for e in lista if e.get("usuario")})
            alertas.append({
                "regra": "forca_bruta_ssh",
                "severidade": "alta",
                "ip": ip,
                "quando": lista[0].get("quando"),
                "eventos": len(lista),
                "resumo": f"{len(lista)} falhas de login ssh de {ip} "
                          f"(usuários tentados: {', '.join(usuarios[:5]) or 'vários'})",
            })
    return alertas


TODAS = [forca_bruta_ssh]


def roda_todas(eventos):
    alertas = []
    for regra in TODAS:
        alertas += regra(eventos)
    return alertas
