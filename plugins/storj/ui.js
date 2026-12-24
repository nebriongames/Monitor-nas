(function(){
  var H = window.MonitorNAS || {};
  var $ = H.$ || function(id){ return document.getElementById(id); };
  var esc = H.esc || function(s){ return String(s == null ? "" : s); };
  var api = H.api;
  var toast = H.toast || function(){};
  var AUTH = {
    get authenticated(){ var a = H.getAuth ? H.getAuth() : null; return !!(a && a.authenticated); }
  };
  // ===================== Aba Storj (somente autenticado) =====================
  var SJ = {view: "monitor", data: null, loading: false, loadedAt: 0, err: null,
            f: {nas: "all", dono: "all", estado: "all", q: ""}};
  var SJ_NAS_ORDER = [];
  var SJ_NAS_COLORS = {NAS1: "#38bdf8", NAS3: "#a78bfa", NAS7: "#4ade80", NAS8: "#f59e0b"};
  var SJ_FALLBACK_COLORS = ["#38bdf8", "#a78bfa", "#4ade80", "#f59e0b", "#f87171"];
  var SJ_OWNER_COLORS = {A: "#0ea5e9", B: "#8b5cf6"};
  // Tabela única de 10 esquemas (mesma do Monitor NAS). Prefere window.MonitorNAS quando disponível.
  var NAS_COLOR_SCHEMES = [
    {bg: "#241111", accent: "#ef4444"},
    {bg: "#26150e", accent: "#fb923c"},
    {bg: "#241a11", accent: "#f59e0b"},
    {bg: "#18210f", accent: "#a3e635"},
    {bg: "#0d1f1a", accent: "#4ade80"},
    {bg: "#0d2022", accent: "#14b8a6"},
    {bg: "#111a2e", accent: "#38bdf8"},
    {bg: "#12142b", accent: "#6366f1"},
    {bg: "#17112e", accent: "#a855f7"},
    {bg: "#1a1d24", accent: "#f3f4f6"}
  ];
  if(H.NAS_COLOR_SCHEMES && H.NAS_COLOR_SCHEMES.length === 10) NAS_COLOR_SCHEMES = H.NAS_COLOR_SCHEMES;
  var SJ_PALETTE_COLORS = NAS_COLOR_SCHEMES.map(function(s){ return s.accent; });
  function syncLiveSchemes(){
    var live = window.MonitorNAS && window.MonitorNAS.NAS_COLOR_SCHEMES;
    if(live && live.length === 10){
      NAS_COLOR_SCHEMES = live;
      SJ_PALETTE_COLORS = live.map(function(s){ return s.accent; });
    }
  }
  function nasColorKey(name, ip){
    if(H.nasColorKey) return H.nasColorKey(name, ip);
    var k = String(name == null ? "" : name).toUpperCase().replace(/[^A-Z0-9]/g, "");
    var m = /^NAS0*(\d+)$/.exec(k);
    if(m) return "NAS" + parseInt(m[1], 10);
    return k || String(ip || "");
  }
  function nasColorIndex(name, ip){
    if(window.MonitorNAS && window.MonitorNAS.nasColorIndex) return window.MonitorNAS.nasColorIndex(name, ip);
    if(H.nasColorIndex) return H.nasColorIndex(name, ip);
    var k = nasColorKey(name, ip);
    var m = /^NAS(\d+)$/.exec(k);
    if(m) return (parseInt(m[1], 10) - 1) % NAS_COLOR_SCHEMES.length;
    var h = 0;
    for(var j = 0; j < k.length; j++) h = (h * 31 + k.charCodeAt(j)) >>> 0;
    return h % NAS_COLOR_SCHEMES.length;
  }
  function nasColorAttr(name, ip){
    if(window.MonitorNAS && window.MonitorNAS.nasColorAttr) return window.MonitorNAS.nasColorAttr(name, ip);
    if(H.nasColorAttr) return H.nasColorAttr(name, ip);
    var i = nasColorIndex(name, ip), sc = NAS_COLOR_SCHEMES[i];
    return {i: i, cls: " nas-col nas-style-" + i, style: ' style="--nc:' + sc.accent + ';--nbg:' + sc.bg + '"'};
  }

  function sjNum(v){ var n = parseFloat(v); return isFinite(n) ? n : 0; }
  function sjFix(n, d){ return sjNum(n).toFixed(d == null ? 2 : d).replace(".", ","); }
  function sjGB(gb){
    gb = sjNum(gb);
    if(gb >= 1000) return sjFix(gb / 1000, 2) + " TB";
    return sjFix(gb, gb >= 100 ? 0 : 1) + " GB";
  }
  function sjUSD(v){ return "US$ " + sjFix(v, 2); }
  function sjPct(u, a){ return a > 0 ? (u / a) * 100 : 0; }
  function sjIsOnline(n){ return n.status === "Online"; }
  function sjQuicBad(n){ return sjIsOnline(n) && String(n.quic || "").toUpperCase() !== "OK"; }
  function sjVerOld(n){ return sjIsOnline(n) && n.atualizado === false; }
  function sjAlert(n){ return !sjIsOnline(n) || sjQuicBad(n) || sjVerOld(n); }
  function sjFill(p){
    if(p >= 95) return "linear-gradient(90deg,#f97316,#ef4444)";
    if(p >= 85) return "linear-gradient(90deg,#f59e0b,#f97316)";
    return null;
  }
  function sjDate(iso){
    if(!iso) return "–";
    var d = new Date(iso); if(isNaN(d.getTime())) return String(iso);
    try{ return d.toLocaleString("pt-BR", {timeZone: "America/Sao_Paulo", day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit"}); }
    catch(e){ return d.toLocaleString("pt-BR"); }
  }

  function sjSetView(v){
    SJ.view = v;
    var view = $("storjView");
    if(view) view.classList.toggle("hidden", v !== "storj");
    if(v === "storj"){
      if(!SJ.data) sjLoad(false); else sjRender();
      window.scrollTo({top: 0});
    }
  }

  function sjAuthChanged(){
    var sw = $("viewSwitch"); if(!sw) return;
    sw.classList.toggle("hidden", !AUTH.authenticated);
    if(!AUTH.authenticated){
      SJ.data = null; SJ.err = null; SJ.loadedAt = 0;
      if(SJ.view === "storj") sjSetView("monitor");
      $("sjBody").innerHTML = "";
    }
  }

  function sjLoad(force){
    if(!AUTH.authenticated || SJ.loading) return;
    SJ.loading = true; SJ.err = null;
    var rb = $("sjRefresh"); rb.disabled = true; rb.classList.add("busy");
    if(!SJ.data) sjRenderSkeleton();
    api("/api/plugins/storj/nodes" + (force ? "?refresh=1" : ""), null, 90000).then(function(j){
      if(j && j._status === 401){ SJ.err = "auth"; return; }
      if(!j || !j.ok || !Array.isArray(j.nodes)){ SJ.err = (j && j.error) || "Resposta inválida do servidor."; return; }
      SJ.data = j; SJ.loadedAt = Date.now();
    }).catch(function(){
      SJ.err = "Não foi possível conectar ao servidor do monitor.";
    }).finally(function(){
      SJ.loading = false; rb.disabled = false; rb.classList.remove("busy");
      if(SJ.view === "storj") sjRender();
      if(force && SJ.data && !SJ.err) toast("Dados Storj atualizados.");
    });
  }

  function sjRenderSkeleton(){
    var kpi = "";
    for(var i = 0; i < 4; i++) kpi += '<div class="sj-kpi"><div class="sj-skel" style="height:11px;width:55%"></div><div class="sj-skel" style="height:28px;width:70%;margin-top:12px"></div><div class="sj-skel" style="height:8px;width:100%;margin-top:14px"></div></div>';
    var cols = "";
    for(var c = 0; c < 4; c++){
      var rows = "";
      for(var r = 0; r < 5; r++) rows += '<div class="sj-skel" style="height:62px;border-radius:11px"></div>';
      cols += '<div class="sj-nas nas-style-' + (c % NAS_COLOR_SCHEMES.length) + '" style="--nc:' + SJ_PALETTE_COLORS[c % NAS_COLOR_SCHEMES.length] + '"><div class="sj-nas-h"><div class="sj-skel" style="height:18px;width:40%"></div><div class="sj-skel" style="height:8px;width:100%;margin-top:14px"></div></div><div class="sj-nodes">' + rows + '</div></div>';
    }
    $("sjBody").innerHTML = '<div class="sj-load"><span class="sj-orb"></span>Consultando os 68 nós Storj em paralelo…</div>' +
      '<div class="sj-kpis">' + kpi + '</div><div class="sj-nas-grid">' + cols + '</div>';
  }

  function sjAgg(list){
    var a = {total: 0, online: 0, offline: 0, quic: 0, old: 0, alloc: 0, used: 0, band: 0, usd: 0};
    list.forEach(function(n){
      a.total++;
      if(sjIsOnline(n)) a.online++; else a.offline++;
      if(sjQuicBad(n)) a.quic++;
      if(sjVerOld(n)) a.old++;
      a.alloc += sjNum(n.espaco_alocado_gb); a.used += sjNum(n.espaco_usado_gb);
      a.band += sjNum(n.banda_usada_gb); a.usd += sjNum(n.ganhos_mes_atual_usd);
    });
    return a;
  }

  function sjMatch(n){
    var f = SJ.f;
    if(f.nas !== "all" && n.nas !== f.nas) return false;
    if(f.dono !== "all" && n.dono !== f.dono) return false;
    if(f.estado === "online" && !sjIsOnline(n)) return false;
    if(f.estado === "offline" && sjIsOnline(n)) return false;
    if(f.estado === "alert" && !sjAlert(n)) return false;
    if(f.q){
      var q = f.q.toLowerCase();
      if(String(n.sub || "").toLowerCase().indexOf(q) < 0 && String(n.email || "").toLowerCase().indexOf(q) < 0 &&
         String(n.nodeID || "").toLowerCase().indexOf(q) < 0) return false;
    }
    return true;
  }

  function sjNodeTip(n, num, numNas){
    var alloc = sjNum(n.espaco_alocado_gb), used = sjNum(n.espaco_usado_gb);
    var l = [
      {x: "Nó nº " + num + " · " + n.nas + " nº " + numNas + " · Dono " + n.dono},
      {x: "Email: " + (n.email || "–")},
      {x: "NodeID: " + (n.nodeID || "N/A")},
      {x: "Status: " + n.status, bad: !sjIsOnline(n)},
      {x: "Espaço: " + sjFix(used, 2) + " GB usados de " + sjFix(alloc, 2) + " GB (" + sjFix(sjPct(used, alloc), 1) + "%)"},
      {x: "Livre: " + sjFix(Math.max(0, alloc - used), 2) + " GB"},
      {x: "Banda usada no mês: " + sjFix(n.banda_usada_gb, 2) + " GB"},
      {x: "Ganho estimado no mês: " + sjUSD(n.ganhos_mes_atual_usd)},
      {x: "Versão: v" + (n.versao || "N/A") + (n.versao_permitida ? " (mínima permitida v" + n.versao_permitida + ")" : "") + (sjIsOnline(n) ? (n.atualizado ? " · atualizada" : " · atualização disponível") : ""), bad: sjVerOld(n)},
      {x: "QUIC: " + (n.quic || "N/A"), bad: sjQuicBad(n)},
      {x: "Último ping: " + sjDate(n.ultimo_ping)},
      {x: "Iniciado em: " + sjDate(n.iniciado_em)}
    ];
    if(n.erro) l.push({x: "Aviso: " + n.erro, bad: true});
    l.push({x: "Clique no nome para abrir o dashboard do nó."});
    return JSON.stringify({t: (n.url || n.sub || ""), l: l});
  }

  function sjRender(){
    syncLiveSchemes();
    var body = $("sjBody");
    if(!AUTH.authenticated){ body.innerHTML = ""; return; }
    if(SJ.err === "auth"){ sjSetView("monitor"); return; }
    if(!SJ.data){
      if(SJ.loading){ sjRenderSkeleton(); return; }
      if(SJ.err){
        body.innerHTML = '<div class="sj-err"><h3>Não foi possível carregar o painel Storj</h3><p>' + esc(SJ.err) + '</p>' +
          '<button type="button" class="sj-refresh" id="sjRetry"><span>Tentar novamente</span></button></div>';
        var rt = $("sjRetry"); if(rt) rt.addEventListener("click", function(){ sjLoad(true); });
        return;
      }
      sjRenderSkeleton(); return;
    }
    var d = SJ.data, nodes = d.nodes || [];
    $("sjPeriod").textContent = "Período " + (d.period || "");
    $("sjTime").textContent = "Última atualização: " + (d.fetched_at || "–") + " (BRT)";
    var fr = $("sjFresh");
    fr.classList.toggle("cache", !!d.cached);
    $("sjFreshTxt").textContent = d.cached ? ("Cache · " + (d.cache_age_sec || 0) + " s atrás") : ("Tempo real · " + sjFix(d.duration_sec || 0, 1) + " s");

    var vis = nodes.filter(sjMatch);
    var filtered = vis.length !== nodes.length;
    var A = sjAgg(vis);
    var pct = sjPct(A.used, A.alloc);
    var owners = {};
    vis.forEach(function(n){ var k = n.dono || "?"; if(!owners[k]) owners[k] = []; owners[k].push(n); });
    var ownerKeys = Object.keys(owners).sort();
    var oJ = sjAgg(owners[ownerKeys[0]] || []), oE = sjAgg(owners[ownerKeys[1]] || []);
    var alerts = A.quic + A.old;

    var h = "";
    if(SJ.err) h += '<div class="sj-err" style="padding:12px"><p style="margin:0">Falha ao atualizar: ' + esc(SJ.err) + ' — exibindo os últimos dados obtidos.</p></div>';
    if(filtered) h += '<div class="sj-sub" style="margin:0 2px 8px">Mostrando <b>' + vis.length + '</b> de ' + nodes.length + ' nós (filtros ativos)</div>';

    // KPIs
    h += '<div class="sj-kpis">';
    h += '<div class="sj-kpi" style="--accent:#22c55e"><div class="kh"><span class="k">Nós online</span><span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg></span></div>' +
      '<div class="v">' + A.online + '<small>/ ' + A.total + '</small></div>' +
      '<div class="s">' + (A.offline ? '<span class="sj-mini bad">' + A.offline + ' offline</span>' : '<span class="sj-mini ok">Todos online</span>') +
      (A.quic ? '<span class="sj-mini warn">' + A.quic + ' QUIC</span>' : '') + (A.old ? '<span class="sj-mini warn">' + A.old + ' desatualizado' + (A.old > 1 ? 's' : '') + '</span>' : '') +
      (!alerts && !A.offline ? '<span class="sj-mini mut">Sem alertas</span>' : '') + '</div>' +
      '<div class="sj-bar"><i style="width:' + (A.total ? (A.online / A.total * 100).toFixed(1) : 0) + '%;--fill:linear-gradient(90deg,#22c55e,#4ade80)"></i></div></div>';

    h += '<div class="sj-kpi" style="--accent:#38bdf8"><div class="kh"><span class="k">Espaço usado / alocado</span><span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5"/><path d="M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/></svg></span></div>' +
      '<div class="v">' + sjGB(A.used) + '<small>/ ' + sjGB(A.alloc) + '</small></div>' +
      '<div class="s"><span>Livre <b>' + sjGB(Math.max(0, A.alloc - A.used)) + '</b></span><span><b>' + sjFix(pct, 1) + '%</b> ocupado</span></div>' +
      '<div class="sj-bar"><i style="width:' + Math.min(100, pct).toFixed(1) + '%' + (sjFill(pct) ? ';--fill:' + sjFill(pct) : '') + '"></i></div></div>';

    h += '<div class="sj-kpi" style="--accent:#f59e0b"><div class="kh"><span class="k">Banda usada no mês</span><span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 17 17 7"/><path d="M7 7h10v10"/></svg></span></div>' +
      '<div class="v">' + sjGB(A.band) + '</div>' +
      '<div class="s"><span>Média por nó <b>' + sjGB(A.total ? A.band / A.total : 0) + '</b></span></div></div>';

    var totOwn = ownerKeys.reduce(function(s, k){ return s + sjAgg(owners[k]).usd; }, 0);
    var ownerBits = ownerKeys.map(function(k, i){
      var col = SJ_OWNER_COLORS[k] || SJ_PALETTE_COLORS[i % SJ_PALETTE_COLORS.length];
      return '<span style="color:' + col + '">' + esc(k) + ' <b style="color:' + col + '">' + sjUSD(sjAgg(owners[k]).usd) + '</b></span>';
    }).join("");
    var splitBits = ownerKeys.map(function(k, i){
      var col = SJ_OWNER_COLORS[k] || SJ_PALETTE_COLORS[i % SJ_PALETTE_COLORS.length];
      var o = sjAgg(owners[k]);
      return '<i style="width:' + (totOwn ? (o.usd / totOwn * 100).toFixed(1) : 0) + '%;background:' + col + '"></i>';
    }).join("");
    h += '<div class="sj-kpi" style="--accent:#a78bfa"><div class="kh"><span class="k">Ganhos estimados do mês</span><span class="ic"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v20"/><path d="M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/></svg></span></div>' +
      '<div class="v">' + sjUSD(A.usd) + '</div>' +
      '<div class="s">' + ownerBits + '</div>' +
      '<div class="sj-split">' + splitBits + '</div></div>';
    h += '</div>';

    // Donos
    h += '<div class="sj-sect">Resumo por dono</div><div class="sj-owners">';
    ownerKeys.forEach(function(k, i){
      var o = sjAgg(owners[k]), op = sjPct(o.used, o.alloc);
      var oc = SJ_OWNER_COLORS[k] || SJ_PALETTE_COLORS[i % SJ_PALETTE_COLORS.length];
      h += '<div class="sj-owner" style="--oc:' + oc + '"><div class="oh"><div class="sj-ava">' + esc(k) + '</div>' +
        '<div><div class="on">Dono ' + k + '</div><div class="om">' + o.total + ' nó' + (o.total === 1 ? '' : 's') + ' · ' + o.online + ' online' + (o.offline ? ' · <span style="color:#fca5a5">' + o.offline + ' offline</span>' : '') + '</div></div>' +
        '<div class="ou"><div class="uv">' + sjUSD(o.usd) + '</div><div class="ul">ganho no mês' + (A.usd ? ' · ' + sjFix(o.usd / A.usd * 100, 0) + '%' : '') + '</div></div></div>' +
        '<div class="sj-bar"><i style="width:' + Math.min(100, op).toFixed(1) + '%;--fill:linear-gradient(90deg,' + oc + ',color-mix(in srgb,' + oc + ' 50%,#fff))"></i></div>' +
        '<div class="sj-ogrid"><div><div class="l">Usado / alocado</div><div class="n">' + sjGB(o.used) + ' / ' + sjGB(o.alloc) + ' <span style="color:var(--mut);font-weight:600">(' + sjFix(op, 1) + '%)</span></div></div>' +
        '<div><div class="l">Banda no mês</div><div class="n" style="color:#fcd34d">' + sjGB(o.band) + '</div></div>' +
        '<div><div class="l">Média por nó</div><div class="n">' + sjUSD(o.total ? o.usd / o.total : 0) + '</div></div></div></div>';
    });
    h += '</div>';

    // NAS
    var nasNames = [];
    nodes.forEach(function(n){ if(nasNames.indexOf(n.nas) < 0) nasNames.push(n.nas); });
    nasNames.sort(function(a, b){
      var ia = SJ_NAS_ORDER.indexOf(a), ib = SJ_NAS_ORDER.indexOf(b);
      if(ia < 0) ia = 99; if(ib < 0) ib = 99;
      return ia - ib || String(a).localeCompare(String(b));
    });
    var numAll = {}, numNas = {}, cntNas = {};
    nodes.forEach(function(n, i){ numAll[i] = i + 1; cntNas[n.nas] = (cntNas[n.nas] || 0) + 1; numNas[i] = cntNas[n.nas]; });

    h += '<div class="sj-sect">Nós por NAS</div>';
    if(!vis.length) h += '<div class="sj-err" style="border-color:var(--line);background:rgba(14,23,41,.7)"><h3 style="color:#e2e8f0">Nenhum nó encontrado</h3><p>Ajuste os filtros ou a busca.</p></div>';
    h += '<div class="sj-nas-grid">';
    nasNames.forEach(function(nm, ci){
      var idxAll = [];
      nodes.forEach(function(n, i){ if(n.nas === nm) idxAll.push(i); });
      var idxVis = idxAll.filter(function(i){ return sjMatch(nodes[i]); });
      if(!idxVis.length) return;
      var S = sjAgg(idxVis.map(function(i){ return nodes[i]; }));
      var sp = sjPct(S.used, S.alloc);
      var pi = nasColorIndex(nm);
      var col = SJ_PALETTE_COLORS[pi];
      h += '<section class="sj-nas nas-style-' + pi + '" style="--nc:' + col + '"><div class="sj-nas-h"><div class="sj-nas-t"><span class="nm title-' + pi + '"><span class="dotc"></span>' + esc(nm) + '</span><span class="usd">' + sjUSD(S.usd) + '</span></div>' +
        '<div class="sj-nas-m"><div><div class="l">Online</div><div class="n"><span style="color:#86efac">' + S.online + '</span> / ' + S.total + (S.offline ? ' <span style="color:#fca5a5">· ' + S.offline + ' off</span>' : '') + '</div></div>' +
        '<div><div class="l">Banda</div><div class="n" style="color:#fcd34d">' + sjGB(S.band) + '</div></div>' +
        '<div><div class="l">Alertas</div><div class="n">' + ((S.quic + S.old) ? '<span style="color:#fcd34d">' + (S.quic + S.old) + '</span>' : '<span style="color:#86efac">0</span>') + '</div></div></div>' +
        '<div class="sj-bar" style="height:7px"><i class="fill-' + pi + '" style="width:' + Math.min(100, sp).toFixed(1) + '%"></i></div>' +
        '<div class="sj-nas-b"><span>' + sjGB(S.used) + ' de ' + sjGB(S.alloc) + '</span><b class="title-' + pi + '">' + sjFix(sp, 1) + '%</b></div></div>';
      h += '<div class="sj-nodes">';
      idxVis.forEach(function(i){
        var n = nodes[i], on = sjIsOnline(n);
        var al = sjNum(n.espaco_alocado_gb), us = sjNum(n.espaco_usado_gb), np = sjPct(us, al);
        var url = n.url || ("https://" + encodeURIComponent(n.sub || ""));
        if(url && url.indexOf("http") !== 0) url = "https://" + url;
        h += '<div class="sj-node tip' + (on ? '' : ' off') + '" data-tip="' + esc(sjNodeTip(n, numAll[i], numNas[i])) + '">' +
          '<div class="sj-node-r1"><span class="sj-dot' + (on ? '' : ' off') + '"></span><span class="idx">' + String(numAll[i]).padStart(2, "0") + '·' + String(numNas[i]).padStart(2, "0") + '</span>' +
          '<a class="sub" href="' + url + '" target="_blank" rel="noopener noreferrer">' + esc(n.sub) + '</a>' +
          '<span class="sj-own ' + esc(n.dono) + '">' + esc(n.dono) + '</span>' +
          '<span class="usd">' + sjUSD(n.ganhos_mes_atual_usd) + '</span></div>' +
          '<div class="sj-bar"><i' + (sjFill(np) ? '' : ' class="fill-' + pi + '"') + ' style="width:' + Math.min(100, np).toFixed(1) + '%' + (sjFill(np) ? ';--fill:' + sjFill(np) : '') + '"></i></div>' +
          '<div class="sj-node-r3"><span class="sp"><b>' + sjFix(us, 0) + '</b>/' + sjFix(al, 0) + ' GB · ' + sjFix(np, 1) + '%</span><span class="bd">⇅ ' + sjFix(n.banda_usada_gb, 0) + ' GB</span>' +
          '<span class="sj-tags">' + (on ? '<span class="sj-tag ' + (sjQuicBad(n) ? 'q-bad' : 'q-ok') + '">QUIC ' + esc(n.quic || "N/A") + '</span>' +
            '<span class="sj-tag' + (sjVerOld(n) ? ' v-old' : '') + '">v' + esc(n.versao || "N/A") + (sjVerOld(n) ? ' ↑' : '') + '</span>' : '<span class="sj-tag q-bad">Offline</span>') + '</span></div></div>';
      });
      h += '</div></section>';
    });
    h += '</div>';
    body.innerHTML = h;
  }

  (function(){
    var rf = $("sjRefresh");
    if(rf) rf.addEventListener("click", function(){ if(AUTH.authenticated) sjLoad(true); });
    $("sjFilters").addEventListener("click", function(ev){
      var b = ev.target.closest ? ev.target.closest(".sj-seg button") : null; if(!b) return;
      var seg = b.parentNode, key = seg.getAttribute("data-f");
      SJ.f[key] = b.getAttribute("data-v");
      Array.prototype.forEach.call(seg.querySelectorAll("button"), function(x){ x.classList.toggle("on", x === b); });
      sjRender();
    });
    $("sjQ").addEventListener("input", function(){ SJ.f.q = this.value.trim(); sjRender(); });
    // atualização suave enquanto a aba estiver aberta (respeita o cache de 120 s do servidor)
    setInterval(function(){ if(SJ.view === "storj" && AUTH.authenticated && !document.hidden) sjLoad(false); }, 120000);
  })();

  window.MonitorNASPlugins = window.MonitorNASPlugins || {};
  window.MonitorNASPlugins.storj = {
    show: function(){
      var go = function(){ sjSetView("storj"); };
      if(window.MonitorNAS && window.MonitorNAS.loadNasColors) window.MonitorNAS.loadNasColors().then(function(){ syncLiveSchemes(); go(); }).catch(go);
      else if(H.loadNasColors) H.loadNasColors().then(go).catch(go);
      else go();
    },
    hide: function(){ sjSetView("monitor"); }
  };
  window.sjAuthChanged = sjAuthChanged;
})();
