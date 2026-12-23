# Monitor NAS

Aplicação self-hosted para Docker e TrueNAS. Uma única imagem cobre três modos:

| `MODE` | Função |
| --- | --- |
| `host` | Painel web, varredura LAN, Telegram, histórico de temperatura, reboot e fila de upgrades TrueNAS, plugins |
| `peer` | Agente na LAN: `/metrics` com temperatura média dos cores, RAM, rede, discos/pools, apps TrueNAS e versão |
| `externo` | Agente remoto: envia métricas para `PUSH_URL` com `AGENT_TOKEN` e executa reboot/upgrade enfileirados |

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

Use `network_mode: host` e monte `/sys:/sys:ro` para ler sensores, discos e interfaces reais.

Primeiro acesso: defina `ADMIN_USER` e `ADMIN_PASSWORD`. Se a senha não for informada, uma senha inicial é gerada e escrita no log do container.

## TrueNAS

1. Copie `truenas/` para o catálogo customizado ou use **Apps → Discover → Custom App** com o Compose gerado.
2. Monte um dataset em `DATA_DIR`.
3. `API_KEY` é opcional. Ela libera saúde de pools/discos, reboot e upgrade de apps. Crie a chave em **Credentials → API Keys** (ou no menu do usuário **My API Keys**) com permissão de leitura; para reboot/upgrade use uma chave com escrita.
4. TrueNAS 26 remove o REST `/api/v2.0`. O cliente tenta WebSocket JSON-RPC em `/api/current` (`auth.login_with_api_key`) e só cai para REST em versões antigas. O protocolo detectado fica em cache por host. `TRUENAS_VERIFY_SSL=false` aceita certificado local autoassinado.

## Temperatura e alertas

A temperatura da CPU é a média dos cores. O host grava uma amostra por minuto e dispara Telegram após **3 leituras consecutivas acima de 59 °C**. Os cards mostram mínima/máxima do dia e selo de versão (`v1.1.0`).

Os cards de NAS usam 10 paletas unificadas (índices 0–9), compartilhadas com os plugins: azul, roxo, verde, âmbar, vermelho, rosa, turquesa, índigo, lima e laranja. O índice de um NAS numerado é `(n - 1) % 10`.

## Plugins e idioma

Plugins `.py` em `${DATA_DIR}/plugins/` são descobertos automaticamente. Veja [docs/PLUGINS.md](docs/PLUGINS.md).

A interface inclui `pt-BR`, `en` e `es`, detecta o idioma do navegador e guarda a escolha em `localStorage`. `DEFAULT_LANGUAGE` define o padrão.

## Imagem

Tags em `ghcr.io/nebriongames/monitor-nas` são publicadas pelo workflow em `main` e em tags `v*.*.*`.
