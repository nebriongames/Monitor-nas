# Plugins do Monitor NAS

Os plugins ficam em `${DATA_DIR}/plugins/` (padrão `/data/plugins`). Cada plugin pode ser:

- um arquivo `meu_plugin.py`
- uma pasta `meu_plugin/` com `plugin.py` ou `__init__.py`

No primeiro boot o plugin Storj oficial é copiado para `DATA_DIR/plugins` e o par **Contas Storj** → `storj.py` é pré-registrado em `config.json`.

Os plugins ativos são os pares **Título** + **Arquivo** cadastrados em **Configurações**. Opcionalmente o YAML pode trazer `PLUGINS="Contas Storj=storj.py,Outro=outro.py"`.

## Interface

```python
PLUGIN = {
    "id": "exemplo",
    "title": "Exemplo",
    "icon": "<svg ...></svg>",
    "version": "1.0.0",
    "order": 20,
}

def setup(ctx):
    # ctx.data_dir, ctx.data_file("arquivo.json"), ctx.log(...)
    ...

def register_routes(router):
    def hello(hctx):
        return {"ok": True, "plugin": "exemplo"}
    router.get("/hello", hello)  # GET /api/plugins/exemplo/hello

def background(ctx):
    # opcional: loop em thread daemon
    ...

def frontend():
    return {
        "html": "<main class='wrap'>...</main>",
        "css": ".ex{color:#fff}",
        "js": "window.MonitorNASPlugins = window.MonitorNASPlugins || {}; window.MonitorNASPlugins.exemplo = {show: function(){}};",
    }
```

Rotas HTTP do plugin exigem sessão autenticada. O frontend é carregado em `/plugins/<id>/frontend`.

## Controles

- Pares Título + Arquivo em Configurações (persistidos em `config.json`)
- `PLUGINS=Contas Storj=storj.py` — lista inicial opcional no YAML
- Guias visíveis: 1 a 10 (padrão 5), configurável no painel; o restante vai para o menu **Mais…**
- `ENABLED_PLUGINS=storj,exemplo` — lista exclusiva
- `DISABLED_PLUGINS=exemplo` — desliga IDs

## Storj (referência)

- Backend: `plugins/storj.py`
- UI: `plugins/storj/ui.html`, `ui.css`, `ui.js`
- Dados: `${DATA_DIR}/storj.json` com hot-reload por `mtime`
- JSON inválido: mantém a última lista válida
- Exemplo: `examples/storj.example.json` com chaves `nas`, `dono`, `sub`, `email`
- URL do nó: campo opcional `url`, ou `STORJ_NODE_BASE` (padrão `https://{sub}.example.com`)
- API: `GET /api/plugins/storj/nodes?refresh=1`
- Cores: os 10 esquemas (`nas-style-0` … `nas-style-9`) são os mesmos dos cards do Monitor NAS, em ordem do arco-íris e com cinza/branco no último índice. O plugin deve usar `window.MonitorNAS.nasColorIndex` / `NAS_COLOR_SCHEMES`

O JS do plugin usa `window.MonitorNAS` (`$`, `api`, `esc`, `toast`, `getAuth`) e registra `window.MonitorNASPlugins.<id>.show()`.
