# Monitor NAS plugins

Plugins live in `/data/plugins/` (or `${DATA_DIR}/plugins` if you override `DATA_DIR`). Register each plugin in **Settings** as a Title + File pair. Accepted extensions: `.py` and `.html`. At most **5** plugins can be registered.

On first boot the panel writes `/data/plugins/README.md` when that file is missing.

## Pure HTML (`.html`)

A single self-contained `.html` file with `<style>` and `<script>` inside. The file is rendered in the plugin tab body. `<script>` tags run when the tab is mounted.

```html
<style>.hello{padding:16px;color:#e8effa}</style>
<div class="hello"><h2>Hello</h2><p id="msg">Loaded.</p></div>
<script>
  document.getElementById("msg").textContent = "This script runs in the tab.";
</script>
```

## Python (`.py`) + optional HTML

At most two files with the same stem, for example `example.py` + `example.html`.

```python
PLUGIN = {
    "id": "example",
    "title": "Example",
    "icon": "<svg ...></svg>",
    "version": "1.0.0",
    "order": 20,
}

def setup(ctx):
    # ctx.data_dir, ctx.data_file("file.json"), ctx.log(...)
    ...

def register_routes(router):
    def hello(hctx):
        return {"ok": True, "plugin": "example"}
    router.get("/hello", hello)  # GET /api/plugins/example/hello

def background(ctx):
    # optional daemon loop
    ...

def frontend():
    return {
        "html": "<main class='wrap'><style>.ex{color:#fff}</style><p>Hi</p><script>console.log('ok')</script></main>",
    }
```

If `frontend()` is omitted or returns no HTML, the loader uses the sibling `<stem>.html` when it exists. Embedded `<style>` and `<script>` run in the tab.

Plugin HTTP routes require an authenticated session. The frontend is loaded from `/plugins/<id>/frontend`.

Plugins that append floating nodes to `document.body` or attach listeners to `document` / `window` should register a cleanup callback with `window.__monitorPluginCleanup(fn)` and also listen for the `monitor:plugin-unmount` event. The host panel calls those hooks when leaving the plugin tab, saving Settings, or removing the plugin.

## Controls

- Title + File pairs in Settings (stored in `config.json`)
- Optional legacy `PLUGINS="Example=example.py"` is still read if present
- Visible plugin tabs are fixed at 5
- `ENABLED_PLUGINS=example` — exclusive list
- `DISABLED_PLUGINS=example` — disable IDs
