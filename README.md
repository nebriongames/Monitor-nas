# Monitor NAS

Aplicação self-hosted para Docker e TrueNAS. Uma única imagem cobre três papéis:

| `ROLE` | Função |
| --- | --- |
| `central` | Painel web, varredura dos servidores e aparelhos adicionados, Telegram, histórico de temperatura, reboot e fila de upgrades TrueNAS, plugins |
| `peer` | Agente na LAN: `/metrics` com temperatura média dos cores, RAM, rede, discos/pools, apps TrueNAS e versão |
| `externo` | Agente remoto: envia métricas para `PUSH_URL` com `AGENT_TOKEN` e executa reboot/upgrade enfileirados |

`MODE` continua aceito por compatibilidade (`host` vira `central`). O identificador interno do nó é derivado de `NODE_IP`; `NODE_NAME` é o nome exibido. `NODE_ID` legado ainda é respeitado se for informado.

Todos os dados mutáveis ficam em `DATA_DIR` (padrão `/data`): `config/`, `plugins/`, `history/` e arquivos como `storj.json`.

## Docker

```bash
docker build -t monitor-nas:local .
docker compose up -d monitor-host
```

Agente LAN:

```bash
docker compose --profile peer up -d monitor-peer
```

Agente remoto:

```bash
# defina PUSH_URL e AGENT_TOKEN no ambiente
docker compose --profile externo up -d monitor-externo
```

`network_mode: host` é uma opção do Docker: ela permite o scan da LAN e o acesso a `https://127.0.0.1` do TrueNAS. `ROLE` define o papel do Monitor NAS. Monte `/sys:/sys:ro` para ler sensores, discos e interfaces reais.

Primeiro acesso: defina `ADMIN_USER` e `ADMIN_PASSWORD`. Se a senha não for informada, uma senha inicial é gerada e escrita no log do container. Depois do primeiro boot, usuários extras podem ser criados em **Configurações**.

Cadastro de servidores locais e peers na LAN aceita `IP:porta_inicial-porta_final` (ex.: `10.0.0.10:9100-9199`). Servidores fora da rede usam o modo push (`ROLE=externo`).

A verificação automática padrão é de 1 minuto (1–1000), configurável no painel. As guias de plugins visíveis vão de 1 a 10 (padrão 5).

## TrueNAS

1. Copie `truenas/` para o catálogo customizado ou use **Apps → Discover → Custom App** com o Compose gerado.
2. Monte um dataset em `DATA_DIR`.
3. `API_KEY` é opcional. Ela libera saúde de pools/discos, reboot e upgrade de apps. Crie a chave em **Credentials → API Keys** (ou no menu do usuário **My API Keys**) com permissão de leitura; para reboot/upgrade use uma chave com escrita.
4. TrueNAS 26 remove o REST `/api/v2.0`. O cliente tenta WebSocket JSON-RPC em `/api/current` (`auth.login_with_api_key`) e só cai para REST em versões antigas. O protocolo detectado fica em cache por host. `TRUENAS_VERIFY_SSL` permanece interno com padrão `false` e só entra no ambiente se for explicitado; isso aceita certificado local autoassinado.

## Temperatura e alertas

A temperatura da CPU é a média dos cores. O host grava uma amostra por minuto e dispara Telegram após **3 leituras consecutivas acima de 59 °C**. Os cards mostram mínima/máxima do dia e selo de versão (`v1.2.0`).

Os cards de NAS usam 10 paletas unificadas em ordem do arco-íris (índices 0–9): vermelho, laranja, amarelo/âmbar, lima, verde, turquesa, azul, índigo, roxo e cinza com branco. O índice de um NAS numerado é `(n - 1) % 10`. Todas as paletas podem ser editadas em Configurações, com restauração dos padrões.

## Rede, plugins e idioma

A tela principal lista só os aparelhos adicionados pelo usuário. Em **Configurações**, **Identificar aparelhos na minha rede** dispara a descoberta da LAN; cada item pode ser incluído no monitor. A hierarquia **Conectado em** permanece nos cards.

Plugins entram como pares **Título** + **Arquivo**, carregados de `${DATA_DIR}/plugins/`. No primeiro boot o `storj.py` embutido é copiado e o par `Contas Storj` → `storj.py` é pré-registrado. Também é possível informar `PLUGINS="Contas Storj=storj.py"` no YAML. Veja [docs/PLUGINS.md](docs/PLUGINS.md).

A interface inclui `pt-BR`, `en` e `es`, detecta o idioma do navegador e guarda a escolha em `localStorage`. `DEFAULT_LANGUAGE` define o padrão.

Em Configurações também é possível exportar e importar `config.json` (sem credenciais de `auth.json`/`telegram.json`).

## Imagem

Tags em `ghcr.io/nebriongames/monitor-nas` são publicadas pelo workflow em `main` e em tags `v*.*.*`.
