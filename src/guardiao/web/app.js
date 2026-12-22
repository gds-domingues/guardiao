"use strict";

const $ = selector => document.querySelector(selector);
const $$ = selector => document.querySelectorAll(selector);
const format = number => number.toLocaleString("pt-BR");
const clock = seconds => new Date(seconds * 1000).toISOString().slice(11, 19);
const labels = {input: "inet guardiao input", routed: "inet guardiao_route forward", bridge: "bridge guardiao_bridge forward"};
const modes = {demo: "Demonstração", capture: "Captura", live: "Ao vivo"};
const statuses = {match: "Plano em dia", different: "Plano divergente", none: "Sem plano", error: "Inconclusivo"};
const paths = {
  grid: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  list: "M9 5h12M9 12h12M9 19h12M3 5h1M3 12h1M3 19h1",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  diff: "M7 21V4M3 8l4-4 4 4M17 3v17M13 16l4 4 4-4",
  lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3",
  help: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 5 2c-2 1-2 2-2 3M12 17h.01",
  host: "M3 4h18v13H3zM12 17v3M8 20h8",
  route: "M2 13h20v7H2zM5 13V4M19 13V4M6 16.5h.2M10 16.5h.2M14 16.5h.2",
  bridge: "M2 16h20M6 20V4M18 20V4M2 13q3-2 4-7c3 8 9 8 12 0q1 5 4 7M12 12v4",
  check: "M21 6l-12 12-6-6",
  shield: "M12 2L3 6v5c0 5 4 9 9 11 5-2 9-6 9-11V6zM8 12l3 3 5-6",
  accept: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M7 12l3.5 3.5L17 9",
  drop: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M5 5l14 14",
  rank: "M4 5h16M4 12h11M4 19h6",
  arrow: "M4 12h16M14 6l6 6-6 6",
  search: "M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0M16 16l6 6",
  close: "M6 6l12 12M18 6L6 18",
  pause: "M8 5v14M16 5v14",
  play: "M6 4l14 8-14 8z",
};

// Todos os dados da captura e do journal entram no DOM como texto.
function element(tag, name = "", value = "") {
  const node = document.createElement(tag);
  node.className = name;
  node.textContent = value;
  return node;
}

function svg(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

function icon(name) {
  const node = svg("svg", {class: "icon", viewBox: "0 0 24 24", "aria-hidden": true});
  node.append(svg("path", {d: paths[name]}));
  return node;
}

$$("[data-icon]").forEach(node => node.replaceWith(icon(node.dataset.icon)));

let snapshot, scope, paused = false, view = "overview", page = 0, exact = false;
const current = () => snapshot.scopes[scope];
const token = location.hash.slice(1);
const pageSize = 12;

function line(points) {
  // Suavizar entre medições sem criar máximos ou mínimos intermediários.
  let d = "M" + points[0];
  for (let i = 1; i < points.length; i++) {
    const [x, y] = points[i], [px, py] = points[i - 1], mid = (px + x) / 2;
    d += ` C${mid} ${py} ${mid} ${y} ${x} ${y}`;
  }
  return d;
}

function spark(series) {
  const node = svg("svg", {class: "spark", viewBox: "0 0 90 30", "aria-hidden": true});
  const max = Math.max(1, ...series);
  const points = series.map((n, i) => [1 + 88 * i / (series.length - 1), 27 - 25 * n / max]);
  node.append(svg("path", {d: line(points), fill: "none", stroke: "currentColor", "stroke-width": 2}));
  return node;
}

function metrics(data) {
  const total = action => data.rules.reduce((n, r) => n + (r.action === action ? r.packets : 0), 0);
  const accept = total("accept"), drop = total("drop");
  const recent = data.history.slice(-18);
  const cards = [
    ["Pacotes contados", "pulse", accept + drop, recent.map(p => p.accept + p.drop)],
    ["Permitidos", "accept", accept, recent.map(p => p.accept)],
    ["Bloqueados", "drop", drop, recent.map(p => p.drop)],
    ["Regras ativas", "shield", data.rules.length, []],
  ];
  $("#metrics").replaceChildren(...cards.map(([label, kind, value, series]) => {
    const card = element("div", "panel " + kind), title = element("div", "card-title");
    title.append(icon(kind), label);
    const row = element("div", "flex"), amount = element("strong", "", data.policy ? format(value) : "—");
    row.append(amount);
    if (series.length > 1) row.append(spark(series));
    if (kind === "shield" && data.policy) row.append(element("code", "", "padrão " + data.policy));
    card.append(title, row);
    return card;
  }));
}

function label(parent, x, y, value, anchor = "end") {
  const text = svg("text", {x, y, "text-anchor": anchor});
  text.textContent = value;
  parent.append(text);
}

function plot(history) {
  const seconds = Number($("#period").value);
  const points = history.filter(p => p.time >= history.at(-1).time - seconds);
  const host = $("#graph");
  const width = Math.max(host.clientWidth, 240), height = 192, right = width - 28;
  const left = 39, bottom = height - 26;
  const max = Math.max(1, ...points.flatMap(p => [p.accept, p.drop]));
  const unit = 10 ** Math.max(0, Math.floor(Math.log10(max / 4)));
  const step = Math.ceil(max / (4 * unit)) * unit;
  const start = points[0].time, span = Math.max(1, points.at(-1).time - start);
  const x = t => left + (t - start) * (right - left) / span;
  const y = n => bottom - (bottom - 10) * n / (step * 4);
  const legend = element("div", "legend");
  legend.append(element("span", "accept", "Permitidos"), element("span", "drop", "Bloqueados"));
  const chart = svg("svg", {class: "chart", viewBox: `0 0 ${width} ${height}`, role: "img",
                             "aria-label": "Variação dos pacotes entre coletas, em UTC"});
  for (let i = 0; i <= 4; i++) {
    chart.append(svg("line", {x1: left, y1: y(step*i), x2: right, y2: y(step*i)}));
    label(chart, left - 9, y(step*i) + 4,
          (step*i).toLocaleString("pt-BR", {notation: "compact", maximumFractionDigits: 1}));
  }
  const capacity = Math.min(points.length - 1, Math.floor((right-left) / 82));
  const ticks = [6, 5, 4, 3, 2, 1].find(n => n <= capacity && span % n === 0) || 0;
  for (let i = 0; i <= ticks; i++) {
    const t = start + Math.round(span * i / (ticks || 1));
    label(chart, x(t), height - 3, clock(t), "middle");
  }
  for (const kind of ["accept", "drop"]) {
    const coords = points.map(p => [x(p.time), y(p[kind])]);
    const d = line(coords), [endX, endY] = coords.at(-1);
    const gradient = svg("linearGradient", {id: kind, class: kind, x1: 0, y1: 0, x2: 0, y2: 1});
    gradient.append(svg("stop", {offset: 0, "stop-color": "currentColor", "stop-opacity": .2}),
                    svg("stop", {offset: 1, "stop-color": "currentColor", "stop-opacity": .01}));
    chart.append(gradient,
      svg("path", {d: d + ` L${endX} ${bottom} H${left} Z`, fill: `url(#${kind})`}),
      svg("path", {d, class: kind, fill: "none", stroke: "currentColor", "stroke-width": 2.5}),
      svg("circle", {cx: endX, cy: endY, r: 4, class: kind, fill: "currentColor", stroke: "white"}));
  }
  const cursor = svg("g", {class: "cursor", visibility: "hidden"});
  chart.append(cursor);
  function show(i) {
    const p = points[i], at = x(p.time), a = Math.min(Math.max(at - 85, left), width - 177);
    cursor.setAttribute("visibility", "visible");
    cursor.replaceChildren(svg("line", {x1: at, x2: at, y1: 10, y2: bottom}),
      svg("rect", {x: a, y: 7, width: 176, height: 64, rx: 8}));
    label(cursor, a+10, 24, clock(p.time) + " UTC", "start");
    label(cursor, a+10, 43, "Permitidos  " + format(p.accept), "start");
    label(cursor, a+10, 59, "Bloqueados  " + format(p.drop), "start");
  }
  chart.onpointermove = e => {
    const px = e.clientX - chart.getBoundingClientRect().left;
    const distance = p => Math.abs(x(p.time) - px);
    show(points.reduce((best, p, i) => distance(p) < distance(points[best]) ? i : best, 0));
  };
  chart.onpointerleave = () => cursor.setAttribute("visibility", "hidden");
  host.replaceChildren(legend, chart);
}

function bars(node, rows, empty, onClick) {
  node.replaceChildren();
  if (!rows.length) node.append(element("p", "empty", empty));
  for (const [name, count, kind] of rows) {
    const row = element("button", kind ? "bar " + kind : "bar");
    const track = svg("svg", {width: "100%", height: 5, "aria-hidden": true});
    track.append(svg("rect", {width: (100 * count / (rows[0][1] || 1)) + "%", height: 5, rx: 2.5}));
    row.append(element("code", "", name), element("b", "", format(count)), track);
    row.onclick = () => onClick(name);
    node.append(row);
  }
}

function overview(data) {
  metrics(data);
  const counts = new Map();
  for (const e of data.events) if (e.src !== "-") counts.set(e.src, (counts.get(e.src) || 0) + 1);
  const top = entries => [...entries].sort((a,b) => b[1] - a[1]).slice(0, 5);
  bars($("#ranking"), top(counts), "Nenhum evento com IP de origem.", ip => navigate("events", ip));
  const byRule = snapshot.mode === "capture";
  $("#period").hidden = byRule || !data.policy;
  $("#chart-title").textContent = byRule ? "Pacotes por regra" : "Tráfego de pacotes";
  if (byRule) {
    const rows = data.rules.map(r => [r.id, r.packets, r.action]);
    bars($("#graph"), top(rows), "Nenhuma regra com contador.", id => navigate("rules", id));
  } else if (data.history.length) plot(data.history);
  else $("#graph").replaceChildren(element("p", "empty", data.policy ?
    "Aguardando a próxima coleta para medir a variação." : "Sem leitura da cadeia."));
}

function table() {
  const rules = view === "rules", preview = view === "overview";
  const data = current(), rows = rules ? data.rules : data.events;
  $("#table-title").textContent = preview ? "Eventos recentes" : rules ? "Regras da cadeia" : "Histórico de bloqueios";
  $("#all").hidden = !preview;
  $("#filters").hidden = preview;
  $("#pager").hidden = preview;
  const query = $("input").value.toLowerCase().trim();
  const key = rules ? "action" : "proto";
  const values = [...new Set(rows.map(r => r[key]))].sort();
  const filter = $("#filter"), selection = filter.value;
  const opts = [new Option(rules ? "Todas as ações" : "Protocolos", "")];
  for (const value of values) opts.push(new Option(value, value));
  filter.replaceChildren(...opts);
  if (values.includes(selection)) filter.value = selection;
  const matches = preview ? rows : rows.filter(r => {
    if (filter.value && r[key] !== filter.value) return false;
    if (exact) return (rules ? r.id : r.src) === query;
    return Object.values(r).some(v => String(v).toLowerCase().includes(query));
  });
  page = Math.min(page, Math.max(0, Math.ceil(matches.length / pageSize) - 1));
  const begin = page * pageSize, end = Math.min(matches.length, begin + (preview ? 5 : pageSize));
  $("#pager span").textContent = matches.length ? `${begin+1}–${end} de ${matches.length}` : "0 resultados";
  $("#prev").disabled = !page;
  $("#next").disabled = end === matches.length;

  const headers = rules ? ["Ordem", "Regra", "Filtro", "Ação", "Pacotes", "Bytes"] :
    ["Data e hora UTC", "Origem", "Destino", "Protocolo", "Porta", "Ação", "Regra"];
  const heading = element("tr");
  headers.forEach(h => heading.append(element("th", "", h)));
  $("thead").replaceChildren(heading);
  const body = $("tbody");
  body.replaceChildren();
  for (const row of matches.slice(begin, end)) {
    const tr = element("tr");
    const cell = (value, name) => tr.append(element("td", name, value));
    const action = element("td");
    action.append(element("span", "badge " + row.action, row.action === "accept" ? "Permitido" : "Bloqueado"));
    if (rules) {
      cell(rows.indexOf(row) + 1);
      cell(row.id, "mono");
      cell(row.match, "match-text mono");
      tr.append(action);
      cell(format(row.packets));
      cell(format(row.bytes));
    } else {
      const date = row.time.slice(0, 10).split("-").reverse().join("/");
      cell(date + "  " + row.time.slice(11, 19));
      cell(row.src, "mono");
      cell(row.dst, "mono");
      cell(row.proto);
      cell(row.port);
      tr.append(action);
      cell(row.id, "mono");
    }
    Array.from(tr.cells).forEach((td, i) => td.dataset.label = headers[i]);
    body.append(tr);
  }
  if (begin === end) {
    const tr = element("tr"), cell = element("td", "empty", rows.length ?
      "Nenhum resultado com esses filtros." : rules ? "Nenhuma regra disponível." : "Sem eventos neste escopo.");
    cell.colSpan = headers.length;
    tr.append(cell);
    body.append(tr);
  }
}

function differences(data) {
  $("#changes h2").textContent = statuses[data.comparison];
  $("#changes p").textContent = {
    match: "A cadeia observada corresponde ao plano YAML. Os contadores não alteram a comparação.",
    none: "Para comparar este escopo, inicie o painel com --policy " + scope + "=plano.yaml.",
    error: "Confira a disponibilidade da cadeia e a validade do YAML antes de comparar.",
    different: "As linhas em vermelho pertencem à cadeia observada. As verdes mostram o plano YAML.",
  }[data.comparison];
  const diff = $("#changes pre");
  diff.hidden = !data.diff;
  diff.replaceChildren(...data.diff.split("\n").map(line =>
    element("span", line.startsWith("+") ? "added" : line.startsWith("-") ? "removed" : "", line)));
}

function render() {
  const data = current(), live = snapshot.mode === "live";
  for (const tab of $$("[data-scope]")) {
    tab.disabled = !snapshot.scopes[tab.dataset.scope];
    tab.setAttribute("aria-pressed", tab.dataset.scope === scope);
  }
  for (const item of $$("[data-view]")) {
    const active = item.dataset.view === view;
    item.setAttribute("aria-current", active ? "page" : "false");
    if (active) $("h1").textContent = item.textContent;
  }
  const status = data.comparison;
  const compare = $("#compare");
  compare.hidden = view === "diff";
  compare.className = status;
  compare.replaceChildren(icon(status === "match" ? "accept" : "diff"), statuses[status]);
  $("#subtitle").textContent = labels[scope] + (data.policy ? "  ·  política padrão " + data.policy : "");
  $("#mode").textContent = paused ? "Pausado" : snapshot.notice ? "Sem atualização" : modes[snapshot.mode];
  $("#mode").className = "badge " + (live && !paused && !snapshot.notice ? "accept" : "mode");
  const date = new Date(snapshot.time * 1000).toLocaleDateString("pt-BR", {timeZone: "UTC"});
  $("#clock").textContent = (snapshot.mode === "capture" ? "Leitura em " : "") + date + " · " + clock(snapshot.time) + " UTC";
  $("#pause").hidden = !live;
  $("#pause").replaceChildren(icon(paused ? "play" : "pause"), paused ? "Retomar" : "Pausar");
  $("#notice").textContent = [snapshot.notice, data.warning].filter(Boolean).join(" ");
  $("#notice").hidden = !$("#notice").textContent;
  $("#overview").hidden = view !== "overview";
  $("#changes").hidden = view !== "diff";
  $("#records").hidden = view === "diff";
  if (view === "overview") overview(data);
  if (view === "diff") differences(data);
  else table();
}

function navigate(next, search = "") {
  if (!snapshot) return;
  page = 0;
  view = next;
  exact = Boolean(search);
  $("input").value = search;
  $("#filter").value = "";
  render();
  window.scrollTo(0, 0);
}

$$("[data-view]").forEach(b => b.onclick = () => navigate(b.dataset.view));
$$("[data-scope]").forEach(b => b.onclick = () => {
  if (!snapshot) return;
  scope = b.dataset.scope;
  navigate(view);
});
$("#compare").onclick = () => navigate("diff");
$("#all").onclick = () => navigate("events");
$("input").oninput = () => { exact = false; page = 0; table(); };
$("#filter").onchange = () => { page = 0; table(); };
$("#prev").onclick = () => { page--; table(); };
$("#next").onclick = () => { page++; table(); };
$("#period").onchange = () => overview(current());
$("#help").onclick = $("#guide").onclick = () => $("dialog").showModal();
$("#close").onclick = () => $("dialog").close();
window.onresize = () => {
  if (snapshot && view === "overview" && current().history.length) plot(current().history);
};

let busy = false;
async function refresh() {
  if (paused || busy) return;
  busy = true;
  try {
    const response = await fetch("/api/snapshot", {
      headers: {Authorization: "Bearer " + token}, credentials: "omit",
      cache: "no-store", redirect: "error", signal: AbortSignal.timeout(6000),
    });
    if (!response.ok) throw new Error();
    const result = await response.json();
    if (paused) return;
    snapshot = result;
    scope ??= Object.keys(snapshot.scopes).find(s => snapshot.scopes[s].policy) || Object.keys(snapshot.scopes)[0];
    $("#error").hidden = true;
    render();
  } catch {
    $("#error").textContent = snapshot ? "Falha na atualização. Os dados podem estar desatualizados." :
      "Não foi possível carregar o painel. Abra o link completo exibido pelo Guardião no terminal.";
    $("#error").hidden = false;
  } finally {
    busy = false;
  }
}
$("#pause").onclick = () => {
  paused = !paused;
  render();
  if (!paused) refresh();
};
refresh();
setInterval(() => { if (snapshot?.mode === "live") refresh(); }, 3000);
