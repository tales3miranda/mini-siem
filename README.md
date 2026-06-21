# mini-siem

Um SIEM caseiro: lê os logs que o servidor já gera, junta tudo num formato só, guarda num banco e dispara um alerta quando alguma coisa cheira a ataque — força bruta de SSH, alguém fuçando a web atrás do que explorar, sudo apanhando, esse tipo de coisa.

Não é o Wazuh nem o Elastic. É o suficiente pra um servidorzinho onde montar aquela pilha toda seria mais trabalho do que vale. A ideia é a mesma do meu detector de url: regra simples e explicável — você lê a regra e entende exatamente por que o alerta saiu, sem caixa-preta no meio.

Ele também lê o `tentativas.jsonl` do meu [honeypot](https://github.com/tales3miranda/honeypot), então os dois conversam: o honeypot fica de isca no ar, o siem recolhe quem mordeu junto com o resto e te conta numa tela só.

## Como funciona

É um pipeline curtinho, um arquivo por etapa:

1. **coletor** — lê cada log e transforma linha em *evento* (quando, fonte, tipo, ip, usuário). Cada formato tem o seu parser; hoje entende o `auth.log` do linux (ssh e sudo), o access log do nginx e o jsonl do honeypot.
2. **banco** — joga os eventos num sqlite. Cada evento tem uma chave única, então reprocessar o mesmo log não duplica nem te alerta duas vezes da mesma coisa.
3. **regras** — passam por cima dos eventos guardados e devolvem alertas. São quatro:
   - `forca_bruta_ssh` — muitas falhas de senha do mesmo ip numa janela curta
   - `varredura_web` — enxurrada de respostas 4xx do mesmo ip (bot procurando `/admin`, `/.env`, `/wp-login.php`...)
   - `sudo_suspeito` — sudo falhando seguido pro mesmo usuário
   - `toque_no_honeypot` — qualquer batida no honeypot já vale alerta, porque não existe motivo bom pra alguém estar ali
4. **alertas** — mostra na tela (pior primeiro) e grava em `alertas.jsonl`.

## Instalação

Não precisa instalar nada — é tudo biblioteca padrão do Python (3.8+). Sem `pip`, sem dependência.

## Uso

Aponta os logs que você tem:

```
python siem.py --auth /var/log/auth.log
python siem.py --auth /var/log/auth.log --nginx /var/log/nginx/access.log
python siem.py --honeypot ~/honeypot/logs/tentativas.jsonl
```

Tem uns logs de exemplo na pasta `exemplos/` pra você ver funcionando na hora:

```
python siem.py --auth exemplos/auth.log --nginx exemplos/nginx_access.log --honeypot exemplos/honeypot.jsonl
```

Saída:

```
35 eventos lidos, 35 novos no banco.

5 alerta(s):

[ALTA] forca_bruta_ssh  ip=45.227.255.10  quando=2026-06-15 20:14:01
    6 falhas de login ssh de 45.227.255.10 (usuários tentados: admin, oracle, root, test)
[ALTA] toque_no_honeypot  ip=45.227.255.10  quando=2026-06-15 20:40:00
    45.227.255.10 mexeu no honeypot 5 vez(es)
[MEDIA] varredura_web  ip=198.51.100.23  quando=2026-06-15 20:31:00
    16 respostas 4xx pra 198.51.100.23, batendo em 16 caminhos diferentes
[MEDIA] sudo_suspeito  ip=-  quando=2026-06-15 21:02:00
    3 falhas de sudo do usuário 'joao'
[MEDIA] toque_no_honeypot  ip=203.0.113.99  quando=2026-06-15 20:41:30
    203.0.113.99 mexeu no honeypot 1 vez(es)
```

(Repara que o `45.227.255.10` cai em duas regras: tentou ssh na marra e ainda foi cutucar o honeypot. As fontes se cruzam sozinhas porque tudo vira o mesmo tipo de evento.)

Como ele guarda os eventos num banco, dá pra deixar rodando de tempos em tempos (um cron, por exemplo) que ele só te conta o que for novidade.

## Ajustando os limiares

Quantas falhas contam como força bruta, em quantos segundos, quantos 4xx viram varredura — está tudo no topo do `regras.py`, junto e fácil de mexer:

```python
FALHAS_SSH = 5
JANELA_SSH = 120
ERROS_WEB = 15
JANELA_WEB = 60
FALHAS_SUDO = 3
```

A janela do ssh e da web também dá pra mudar na hora com `--janela 300`, sem editar nada.

## Onde ficam as coisas

- `siem.db` — o banco sqlite com os eventos (criado na primeira rodada)
- `alertas.jsonl` — um alerta por linha, em json, pra revisar depois ou jogar noutro script

Os dois ficam ignorados no git.

## Rodando os testes

```
pip install pytest
pytest
```

Os testes montam as linhas de log na mão e rodam o banco em memória — não dependem de arquivo nem de internet.

## Limitações (importante)

- **Roda em lote, não em tempo real.** Ele lê o arquivo do começo ao fim quando você chama; não fica acompanhando o log ao vivo. Pra alerta na hora, um cron de minuto em minuto já resolve a maioria dos casos.
- As regras são por **ip e janela de tempo**, simples de propósito. Um atacante devagar, espaçando as tentativas, passa por baixo do limiar — é o preço de não ter falso positivo a cada duas tentativas.
- Entende **os formatos que eu pus** (auth.log, nginx combined, o jsonl do honeypot). Outro formato de log precisa de um parser novo no `coletor.py`.
- É de **um host só**. Não centraliza log de uma frota inteira; pra isso é Wazuh, Graylog, Elastic e afins.
- A data do `auth.log` não traz o ano, então assumo o ano de agora — vira a data errada num log do ano passado.

## Por que sqlite e arquivo, e não Elasticsearch?

Porque pra um servidor só, Elastic é canhão pra matar mosquito: come RAM, precisa de manutenção e me deixaria mais tempo cuidando da ferramenta do que olhando alerta. O `sqlite` já vem com o Python, dá conta de milhões de eventos numa boa e o arquivo do banco eu copio com `cp`. Quando o problema crescer pra muitos hosts e log em tempo real, aí sim vale a pilha grande — pra um VPS ou um servidorzinho da empresa, isso aqui faz o trabalho e cabe na cabeça.
