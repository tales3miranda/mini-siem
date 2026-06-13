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

# quantas respostas de erro (4xx) do mesmo ip, na janela, pra parecer alguém
# fuçando caminho que não existe atrás de coisa pra explorar.
ERROS_WEB = 15
JANELA_WEB = 60

# sudo falhando várias vezes pro mesmo usuário cheira a tentativa de escalar
# privilégio (ou alguém que esqueceu a senha, mas aí é bom saber também).
FALHAS_SUDO = 3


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


def varredura_web(eventos):
    alertas = []
    erros = [e for e in eventos if e.get("tipo") == "http" and 400 <= e.get("status", 0) < 500]
    for ip, lista in _por_ip(erros).items():
        momentos = sorted(m for m in (_quando(e) for e in lista) if m)
        if _rajada(momentos, ERROS_WEB, JANELA_WEB):
            caminhos = {e.get("caminho") for e in lista if e.get("caminho")}
            alertas.append({
                "regra": "varredura_web",
                "severidade": "media",
                "ip": ip,
                "quando": lista[0].get("quando"),
                "eventos": len(lista),
                "resumo": f"{len(lista)} respostas 4xx pra {ip}, "
                          f"batendo em {len(caminhos)} caminhos diferentes",
            })
    return alertas


def sudo_suspeito(eventos):
    # aqui agrupo por usuário, não por ip: sudo é local, não tem ip remoto.
    alertas = []
    por_usuario = {}
    for e in eventos:
        if e.get("tipo") == "sudo_falho":
            por_usuario.setdefault(e.get("usuario"), []).append(e)
    for usuario, lista in por_usuario.items():
        if len(lista) >= FALHAS_SUDO:
            alertas.append({
                "regra": "sudo_suspeito",
                "severidade": "media",
                "ip": None,
                "quando": lista[0].get("quando"),
                "eventos": len(lista),
                "resumo": f"{len(lista)} falhas de sudo do usuário {usuario!r}",
            })
    return alertas


def toque_no_honeypot(eventos):
    # qualquer evento vindo do honeypot já é suspeito por definição: não existe
    # motivo legítimo pra alguém estar batendo nele.
    alertas = []
    tentativas = [e for e in eventos if e.get("fonte") == "honeypot"]
    for ip, lista in _por_ip(tentativas).items():
        alertas.append({
            "regra": "toque_no_honeypot",
            "severidade": "alta" if len(lista) >= 5 else "media",
            "ip": ip,
            "quando": lista[0].get("quando"),
            "eventos": len(lista),
            "resumo": f"{ip} mexeu no honeypot {len(lista)} vez(es)",
        })
    return alertas


TODAS = [forca_bruta_ssh, varredura_web, sudo_suspeito, toque_no_honeypot]


def roda_todas(eventos):
    alertas = []
    for regra in TODAS:
        alertas += regra(eventos)
    return alertas
