# Testes do mini siem. Monto umas linhas de log na mão, passo pelo coletor e
# pelas regras e confiro o que sai. Não toca em arquivo nem em rede: o banco
# roda em memória (:memory:) e os logs são strings aqui mesmo.

import banco
import coletor
import regras


def linha_falha_ssh(ip, hora, usuario="root"):
    return f"Jun 15 {hora} srv sshd[1]: Failed password for {usuario} from {ip} port 22 ssh2"


def linha_nginx_4xx(ip, seg, caminho):
    return f'{ip} - - [15/Jun/2026:20:31:{seg:02d} -0300] "GET {caminho} HTTP/1.1" 404 153 "-" "x"'


def linha_sudo(usuario, seg):
    return (f"Jun 15 21:00:{seg:02d} srv sudo: pam_unix(sudo:auth): "
            f"authentication failure; logname={usuario} uid=1000 user={usuario}")


def test_coletor_le_falha_de_ssh():
    ev = coletor.evento_auth(linha_falha_ssh("1.2.3.4", "20:00:00", "admin"))
    assert ev["tipo"] == "login_falho"
    assert ev["ip"] == "1.2.3.4"
    assert ev["usuario"] == "admin"


def test_coletor_le_o_invalid_user():
    # "Failed password for invalid user fulano from ..." também tem que pegar o nome
    linha = "Jun 15 20:00:00 srv sshd[1]: Failed password for invalid user oracle from 9.9.9.9 port 22 ssh2"
    ev = coletor.evento_auth(linha)
    assert ev["usuario"] == "oracle"


def test_coletor_le_nginx():
    ev = coletor.evento_nginx(linha_nginx_4xx("9.9.9.9", 0, "/admin"))
    assert ev["fonte"] == "nginx"
    assert ev["status"] == 404
    assert ev["caminho"] == "/admin"


def test_coletor_le_honeypot():
    linha = '{"quando": "2026-06-15 20:00:00", "servico": "ftp", "ip": "5.5.5.5", "usuario": "admin"}'
    ev = coletor.evento_honeypot(linha)
    assert ev["fonte"] == "honeypot"
    assert ev["ip"] == "5.5.5.5"


def test_linha_estranha_nao_vira_evento():
    assert coletor.evento_auth("uma linha qualquer que não é log de nada") is None
    assert coletor.evento_honeypot("{isso não é json}") is None


def test_forca_bruta_dispara_no_limiar():
    eventos = [coletor.evento_auth(linha_falha_ssh("8.8.8.8", f"20:00:{s:02d}")) for s in range(0, 10, 2)]
    alertas = regras.forca_bruta_ssh(eventos)  # 5 falhas em 8s, mesmo ip
    assert len(alertas) == 1
    assert alertas[0]["ip"] == "8.8.8.8"
    assert alertas[0]["severidade"] == "alta"


def test_forca_bruta_nao_dispara_abaixo_do_limiar():
    eventos = [coletor.evento_auth(linha_falha_ssh("8.8.8.8", f"20:00:{s:02d}")) for s in range(0, 8, 2)]
    assert regras.forca_bruta_ssh(eventos) == []  # só 4 falhas


def test_forca_bruta_respeita_a_janela():
    # 5 falhas, mas uma por hora: não é rajada, não deve alertar.
    eventos = [coletor.evento_auth(linha_falha_ssh("8.8.8.8", f"{h:02d}:00:00")) for h in range(10, 15)]
    assert regras.forca_bruta_ssh(eventos) == []


def test_varredura_web_dispara():
    eventos = [coletor.evento_nginx(linha_nginx_4xx("6.6.6.6", s, f"/p{s}")) for s in range(0, 30, 2)]
    alertas = regras.varredura_web(eventos)  # 15 respostas 4xx em 28s
    assert len(alertas) == 1
    assert alertas[0]["ip"] == "6.6.6.6"


def test_sudo_suspeito_agrupa_por_usuario():
    eventos = [coletor.evento_auth(linha_sudo("joao", s)) for s in range(0, 6, 2)]
    alertas = regras.sudo_suspeito(eventos)  # 3 falhas de sudo do joao
    assert len(alertas) == 1
    assert "joao" in alertas[0]["resumo"]


def test_honeypot_qualquer_toque_alerta():
    ev = coletor.evento_honeypot('{"quando": "2026-06-15 20:00:00", "servico": "ssh", "ip": "5.5.5.5"}')
    assert regras.toque_no_honeypot([ev])


def test_banco_nao_duplica():
    ev = coletor.evento_auth(linha_falha_ssh("7.7.7.7", "20:00:00"))
    conn = banco.abre(":memory:")
    assert banco.salva_eventos(conn, [ev]) == 1
    assert banco.salva_eventos(conn, [ev]) == 0   # de novo não entra
    assert len(banco.consulta(conn)) == 1
