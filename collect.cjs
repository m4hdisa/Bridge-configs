var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// scripts/collect-configs.ts
var collect_configs_exports = {};
__export(collect_configs_exports, {
  linksInChannelPage: () => linksInChannelPage,
  withName: () => withName
});
module.exports = __toCommonJS(collect_configs_exports);
var import_node_fs9 = require("node:fs");
var import_node_os4 = require("node:os");
var import_node_path6 = require("node:path");

// src/main/core.ts
var import_node_child_process9 = require("node:child_process");
var import_node_crypto6 = require("node:crypto");
var import_node_events = require("node:events");
var import_node_fs8 = require("node:fs");
var import_node_path5 = require("node:path");

// src/main/config.ts
var import_node_fs = require("node:fs");
var import_node_path = require("node:path");

// src/main/parser.ts
var import_node_crypto2 = require("node:crypto");

// src/main/configfile.ts
var b64 = (s) => Buffer.from(s, "utf8").toString("base64");
var str = (v) => v === void 0 || v === null || v === "" ? void 0 : String(v);
var alpnText = (v) => Array.isArray(v) ? v.join(",") : str(v);
var earlyData = (path, ms) => Number(ms) > 0 && path && !/[?&]ed=/.test(path) ? `${path}${path.includes("?") ? "&" : "?"}ed=${ms}` : path;
function toLink(p) {
  if (p.scheme === "vmess") {
    return `vmess://${b64(
      JSON.stringify({ v: "2", ps: p.name, add: p.host, port: p.port, id: p.user, aid: 0, scy: p.cipher ?? "auto", net: p.network ?? "tcp", type: "none", host: p.hostHeader ?? "", path: p.path ?? p.serviceName ?? "", tls: p.security === "tls" ? "tls" : "", sni: p.sni ?? "", alpn: p.alpn ?? "", fp: p.fp ?? "" })
    )}`;
  }
  const params = new URLSearchParams();
  const add = (k, v) => v && params.append(k, v);
  if (p.scheme === "vless") add("encryption", p.encryption ?? "none");
  add("type", p.network ?? "tcp");
  add("security", p.security ?? "none");
  add("host", p.hostHeader);
  add("path", p.path);
  add("serviceName", p.serviceName);
  add("mode", p.mode);
  add("sni", p.sni);
  add("fp", p.fp);
  add("alpn", p.alpn);
  add("allowInsecure", p.insecure ? "1" : void 0);
  add("pbk", p.pbk);
  add("sid", p.sid);
  add("spx", p.spx);
  add("flow", p.flow);
  add("fm", p.finalmask);
  const host = p.host.includes(":") ? `[${p.host}]` : p.host;
  return `${p.scheme}://${encodeURIComponent(p.user)}@${host}:${p.port}?${params}#${encodeURIComponent(p.name)}`;
}
var ssLink = (method, password, host, port, name) => `ss://${b64(`${method}:${password}`)}@${host.includes(":") ? `[${host}]` : host}:${port}#${encodeURIComponent(name)}`;
function dialerFinalmask(outbound, all) {
  const tag = outbound.streamSettings?.sockopt?.dialerProxy;
  if (!tag) return void 0;
  const fragment = all.find((o) => o.tag === tag)?.settings?.fragment;
  if (!fragment) return null;
  return JSON.stringify({ tcp: [{ type: "fragment", settings: { packets: fragment.packets, length: fragment.length, delay: fragment.interval } }] });
}
function fromXrayOutbound(o, all, name) {
  const dialed = dialerFinalmask(o, all);
  if (dialed === null) return void 0;
  const s = o.settings ?? {};
  const st = o.streamSettings ?? {};
  const target = s.vnext?.[0] ?? s.servers?.[0] ?? s;
  const user = target.users?.[0] ?? target;
  const host = str(target.address);
  const port = Number(target.port);
  if (!host || !port) return void 0;
  if (o.protocol === "shadowsocks") return user.method && user.password ? ssLink(user.method, user.password, host, port, name) : void 0;
  if (o.protocol !== "vless" && o.protocol !== "vmess" && o.protocol !== "trojan") return void 0;
  const credential = str(o.protocol === "trojan" ? user.password : user.id);
  if (!credential) return void 0;
  const network = str(st.network ?? st.method) ?? "tcp";
  const transport = st.wsSettings ?? st.httpupgradeSettings ?? st.xhttpSettings ?? st.splithttpSettings ?? {};
  const tls = st.tlsSettings ?? {};
  const reality = st.realitySettings ?? {};
  return toLink({
    scheme: o.protocol,
    user: credential,
    host,
    port,
    name,
    network: network === "raw" ? "tcp" : network === "websocket" ? "ws" : network,
    path: str(transport.path),
    hostHeader: str(transport.host ?? transport.headers?.Host),
    serviceName: str(st.grpcSettings?.serviceName),
    mode: str(transport.mode),
    security: str(st.security),
    sni: str(tls.serverName ?? reality.serverName),
    fp: str(tls.fingerprint ?? reality.fingerprint),
    alpn: alpnText(tls.alpn),
    insecure: !!tls.allowInsecure,
    pbk: str(reality.password ?? reality.publicKey),
    sid: str(reality.shortId),
    spx: str(reality.spiderX),
    flow: str(user.flow),
    encryption: str(user.encryption),
    cipher: str(user.security),
    finalmask: st.finalmask ? JSON.stringify(st.finalmask) : dialed ?? void 0
  });
}
function fromSingBoxOutbound(o) {
  const host = str(o.server);
  const port = Number(o.server_port);
  const name = str(o.tag) ?? `${host}:${port}`;
  if (!host || !port) return void 0;
  if (o.type === "shadowsocks") return o.method && o.password ? ssLink(o.method, o.password, host, port, name) : void 0;
  if (o.type !== "vless" && o.type !== "vmess" && o.type !== "trojan") return void 0;
  const credential = str(o.type === "trojan" ? o.password : o.uuid);
  if (!credential) return void 0;
  const t = o.transport ?? {};
  const tls = o.tls ?? {};
  return toLink({
    scheme: o.type,
    user: credential,
    host,
    port,
    name,
    network: str(t.type),
    path: earlyData(str(t.path), t.max_early_data),
    hostHeader: str(t.headers?.Host ?? t.host),
    serviceName: str(t.service_name),
    security: tls.enabled ? tls.reality?.enabled ? "reality" : "tls" : void 0,
    sni: str(tls.server_name),
    fp: str(tls.utls?.fingerprint),
    alpn: alpnText(tls.alpn),
    insecure: !!tls.insecure,
    pbk: str(tls.reality?.public_key),
    sid: str(tls.reality?.short_id),
    flow: str(o.flow),
    cipher: str(o.security)
  });
}
function fromClashProxy(o) {
  const host = str(o.server);
  const port = Number(o.port);
  const name = str(o.name) ?? `${host}:${port}`;
  if (!host || !port) return void 0;
  if (o.type === "ss") return o.cipher && o.password ? ssLink(o.cipher, o.password, host, port, name) : void 0;
  if (o.type !== "vless" && o.type !== "vmess" && o.type !== "trojan") return void 0;
  const credential = str(o.type === "trojan" ? o.password : o.uuid);
  if (!credential) return void 0;
  const ws = o["ws-opts"] ?? {};
  const reality = o["reality-opts"];
  return toLink({
    scheme: o.type,
    user: credential,
    host,
    port,
    name,
    network: str(o.network),
    path: earlyData(str(ws.path), ws["max-early-data"]),
    hostHeader: str(ws.headers?.Host),
    serviceName: str(o["grpc-opts"]?.["grpc-service-name"]),
    // Trojan is always TLS in Clash, so the file doesn't have to say so.
    security: reality ? "reality" : o.tls || o.type === "trojan" ? "tls" : void 0,
    sni: str(o.servername ?? o.sni),
    fp: str(o["client-fingerprint"]),
    alpn: alpnText(o.alpn),
    insecure: !!o["skip-cert-verify"],
    pbk: str(reality?.["public-key"]),
    sid: str(reality?.["short-id"]),
    flow: str(o.flow),
    cipher: str(o.cipher)
  });
}
var withoutName = (link) => link.startsWith("vmess://") ? link : link.split("#")[0];
function linksFromConfigFile(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  const links = [];
  for (const config of Array.isArray(parsed) ? parsed : [parsed]) {
    if (!config || typeof config !== "object") continue;
    if (Array.isArray(config.proxies)) links.push(...config.proxies.map(fromClashProxy));
    for (const o of Array.isArray(config.outbounds) ? config.outbounds : []) {
      if (o.type) links.push(fromSingBoxOutbound(o));
      else if (o.protocol) links.push(fromXrayOutbound(o, config.outbounds, str(config.remarks) ?? str(o.tag) ?? "Config"));
    }
  }
  const seen = /* @__PURE__ */ new Set();
  return links.filter((l) => {
    if (!l || seen.has(withoutName(l))) return false;
    seen.add(withoutName(l));
    return true;
  });
}

// src/main/warp.ts
var import_node_crypto = require("node:crypto");
var import_node_zlib = require("node:zlib");

// src/shared/types.ts
var WARP_METHODS = [
  { id: "gool", label: "Gool (WARP in WARP)", hint: "Exits outside Iran: a second WARP hop is opened from inside the first, so Cloudflare gives a foreign address. Much slower than the others, upload most of all.", auto: false },
  { id: "gool-h3", label: "Gool over HTTP/3", hint: "Gool with a faster download than plain Gool. Needs UDP, which some networks block.", auto: false },
  { id: "mim-h2", label: "MASQUE in MASQUE over HTTP/2", hint: "Exits outside Iran another way: a second MASQUE hop inside the first, over TCP. Slower than a single tunnel.", auto: false },
  { id: "mim", label: "MASQUE in MASQUE over HTTP/3", hint: "Exits outside Iran another way: a second MASQUE hop inside the first. Needs UDP, which some networks block.", auto: false },
  { id: "h3", label: "MASQUE over HTTP/3", hint: "Fastest. Needs UDP, which some networks block (often Irancell).", auto: true },
  { id: "wireguard", label: "WireGuard", hint: "As fast as HTTP/3 and shows no server name. Gets through on Irancell, usually not on Hamrah-e Aval. Needs UDP.", auto: true },
  { id: "h2", label: "MASQUE over HTTP/2", hint: "Runs over TCP, for networks that block QUIC / UDP.", auto: true },
  { id: "h2-fragment", label: "HTTP/2 + fragment", hint: "Splits the TLS handshake, for networks that reset it (some home internet).", auto: true },
  { id: "h2-hidden", label: "HTTP/2, hidden name", hint: "Hides the server name from the firewall, so it doesn't depend on a clean one.", auto: true },
  { id: "h2-ipv6", label: "HTTP/2 over IPv6", hint: "For Hamrah-e Aval (MCI), which filters Cloudflare's IPv4 addresses. Needs IPv6.", auto: true },
  { id: "h3-ipv6", label: "HTTP/3 over IPv6", hint: "For Hamrah-e Aval (MCI) too, and faster than HTTP/2. Needs IPv6 and UDP.", auto: true }
];
var WARP_FULL_SPEED = "fast:";
var WARP_FULL_SPEED_REGIONS = ["DE"];
var WARP_FIREFOX = "firefox";
function warpFullSpeedRegion(setting) {
  const region = setting?.startsWith(WARP_FULL_SPEED) ? setting.slice(WARP_FULL_SPEED.length) : void 0;
  return region && WARP_FULL_SPEED_REGIONS.includes(region) ? region : void 0;
}
function usesTun(mode) {
  return mode === "tun" || mode === "per-app";
}
var HEALTH_INTERVAL_MS = 1e3;

// src/main/warp.ts
var WARP_IDENTITY_FILE = "aether-masque.toml";
var WARP_WG_IDENTITY_FILE = "aether.toml";
var FAST_WARP_METHODS = ["h3", "wireguard", "h3-ipv6"];
function showsServerName(method) {
  return method !== "wireguard" && method !== "h2-hidden";
}
var WARP_SHARE_SCHEME = "bridge://warp";
var WARP_STARTER_LIST = [
  "https://raw.githubusercontent.com/m4hdisa/Bridge-configs/main/warp.txt",
  "https://cdn.jsdelivr.net/gh/m4hdisa/Bridge-configs@main/warp.txt"
];
var WARP_STARTER_MARK = "starter-account";
var IDENTITY_FIELDS = /* @__PURE__ */ new Set(["device_id", "access_token", "cert_pem", "key_pem", "cert_issued_at", "ipv4", "ipv6", "wg_private_key", "wg_peer_public_key", "client_id", "organization", "gateway_proxy", "assigned_endpoint"]);
var MAX_IDENTITY_BYTES = 8192;
function newWarpServer() {
  return {
    id: (0, import_node_crypto.randomUUID)(),
    name: "Free WARP (Cloudflare)",
    protocol: "warp",
    server: "Cloudflare WARP",
    port: 0,
    link: "warp://free",
    outbound: { type: "warp" },
    engine: "aether",
    warp: { method: "auto" }
  };
}
function isWarp(s) {
  return s.engine === "aether";
}
function isWarpGateway(peer) {
  const v4 = peer.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/);
  if (v4) {
    const [a, b, c, d, port] = v4.slice(1).map(Number);
    if (c > 255 || d > 255 || port < 1 || port > 65535) return false;
    return a === 162 && b === 159 || a === 188 && b === 114 && c >= 96 && c <= 111;
  }
  const v6 = peer.match(/^\[(2606:4700:[0-9a-f:]+)\]:(\d{1,5})$/i);
  return !!v6 && Number(v6[2]) >= 1 && Number(v6[2]) <= 65535;
}
function checkIdentity(text) {
  const keys = text.split(/\r?\n/).flatMap((l) => l.match(/^([a-z0-9_]+)\s*=/)?.[1] ?? []);
  const bad = keys.find((k) => !IDENTITY_FIELDS.has(k));
  if (bad) throw new Error(`This link's WARP account has an unknown field (${bad})`);
  for (const field of ["device_id", "access_token", "cert_pem", "key_pem"]) {
    if (!keys.includes(field)) throw new Error(`This link's WARP account is missing ${field}`);
  }
}
function warpShareLink(warp, identity, name) {
  checkIdentity(identity);
  const query = new URLSearchParams({ m: warp.method });
  if (warp.peer) query.set("p", warp.peer);
  if (warp.exit) query.set("x", warp.exit);
  query.set("a", (0, import_node_zlib.deflateRawSync)(identity).toString("base64url"));
  return `${WARP_SHARE_SCHEME}?${query}#${encodeURIComponent(name)}`;
}
function parseWarpShareLink(link) {
  const [body, hash] = link.split("#");
  if (!body.startsWith(`${WARP_SHARE_SCHEME}?`)) throw new Error("Not a Bridge WARP link");
  const query = new URLSearchParams(body.slice(WARP_SHARE_SCHEME.length + 1));
  const method = query.get("m");
  if (method !== "auto" && method !== "auto-foreign" && !WARP_METHODS.some((m) => m.id === method)) throw new Error("This WARP link names an unknown method");
  const peer = query.get("p") || void 0;
  if (peer && !isWarpGateway(peer)) throw new Error("This WARP link points at an address outside Cloudflare WARP");
  const exit = query.get("x") || void 0;
  if (exit && !/^[A-Z]{2}$/.test(exit)) throw new Error("This WARP link names an unknown exit country");
  let identity;
  try {
    identity = (0, import_node_zlib.inflateRawSync)(Buffer.from(query.get("a") || "", "base64url"), { maxOutputLength: MAX_IDENTITY_BYTES }).toString("utf8");
  } catch {
    throw new Error("This WARP link is damaged; ask for it again");
  }
  checkIdentity(identity);
  let name = "";
  try {
    name = decodeURIComponent(hash || "");
  } catch {
  }
  return { warp: { method, peer, exit, shared: true }, identity, name: name.slice(0, 80) };
}
function warpServerFromLink(link) {
  const { warp, name } = parseWarpShareLink(link);
  return {
    ...newWarpServer(),
    name: name || `Free WARP \xB7 ${warp.method === "auto" || warp.method === "auto-foreign" ? "Auto" : warpLabel(warp.method)}`,
    server: warp.peer?.replace(/:\d+$/, "") ?? "Cloudflare WARP",
    port: Number(warp.peer?.split(":").pop()) || 0,
    link,
    warp
  };
}
function warpMethods(options) {
  const method = options?.method ?? "auto";
  const fast = WARP_METHODS.filter((m) => m.auto).map((m) => m.id);
  return method === "auto" ? fast : method === "auto-foreign" ? ["gool", "mim-h2", ...fast] : [method];
}
var WARP_FIND_METHODS = ["gool", "mim-h2", ...WARP_METHODS.filter((m) => m.auto).map((m) => m.id)];
function warpLabel(method) {
  return WARP_METHODS.find((m) => m.id === method)?.label ?? method;
}
var MASQUE_SNIS = ["www.chess.com", "chatgpt.com", "stackoverflow.com", "www.riotgames.com", "nodejs.org", "www.hubspot.com", "openai.com"];
var WARP_SNI_CANDIDATES = [
  "www.cloudflare.com",
  ...MASQUE_SNIS,
  "claude.ai",
  "www.perplexity.ai",
  "www.coursera.org",
  "hcaptcha.com",
  "unpkg.com",
  // Two Iranian sites on Cloudflare (see IRANIAN_SNIS), so the test shows whether home-grown names fare better.
  "torob.com",
  "alibaba.ir"
];
var IRANIAN_SNIS = [
  "torob.com",
  "alibaba.ir",
  "sheypoor.com",
  "myket.ir",
  "technolife.ir",
  "jabama.com",
  "ninisite.com",
  "tgju.org",
  "footballi.net",
  "blogfa.com",
  "p30download.ir",
  "beytoote.com",
  "parspack.com",
  "hamyarwp.com",
  "dgkala.com",
  "exir.io"
];
var SNI_FINDER_POOL = dedupe([
  ...WARP_SNI_CANDIDATES.filter((n) => n !== "www.cloudflare.com"),
  ...IRANIAN_SNIS,
  "auth.openai.com",
  "cdn.openai.com",
  "platform.openai.com",
  "sora.com",
  "superuser.com",
  "serverfault.com",
  "askubuntu.com",
  "stackexchange.com",
  "math.stackexchange.com",
  "www.namecheap.com",
  "www.npmjs.com",
  "www.hubspot.com",
  "www.udemy.com",
  "www.patreon.com",
  "www.glassdoor.com",
  "www.wattpad.com",
  "www.grammarly.com",
  "character.ai",
  "poe.com",
  "www.mediafire.com",
  "www.crunchyroll.com",
  "www.khanacademy.org",
  "www.duolingo.com",
  "www.deepl.com"
]);
function dedupe(names) {
  return [...new Set(names)];
}
var WARP_GATEWAYS = [
  ...[
    4,
    31,
    33,
    35,
    36,
    37,
    48,
    49,
    53,
    54,
    58,
    60,
    63,
    64,
    65,
    69,
    71,
    72,
    74,
    75,
    77,
    79,
    80,
    82,
    86,
    89,
    109,
    114,
    116,
    120,
    123,
    124,
    125,
    127,
    131,
    135,
    137,
    141,
    145,
    147,
    169,
    172,
    175,
    176,
    178,
    183,
    184,
    186,
    192,
    195,
    197,
    198,
    202,
    203,
    204,
    205,
    206,
    207,
    213,
    216,
    219,
    226,
    227,
    230,
    231,
    232,
    233,
    234,
    239,
    240,
    241,
    244,
    245,
    250
  ].map((n) => `162.159.198.${n}`),
  ...[[34, 39], [41, 79], [81, 162], [164, 254]].flatMap(([from, to]) => Array.from({ length: to - from + 1 }, (_, i) => `162.159.199.${from + i}`))
];
var GATEWAY_REST_MS = 30 * 60 * 1e3;
var WARP_OWN_GATEWAY_MS = 1e4;
function takeGateway(used, now = Date.now(), random = Math.random) {
  const rested = WARP_GATEWAYS.filter((ip2) => now - (used.get(ip2) ?? -Infinity) >= GATEWAY_REST_MS);
  const from = rested.length ? rested : WARP_GATEWAYS;
  const ip = from[Math.floor(random() * from.length)];
  used.set(ip, now);
  return `${ip}:443`;
}
var WARP_H3_ADDRESSES = ["162.159.198.2", "162.159.199.1"];
var WARP_H3_PORTS = [443, 8443, 4500, 500, 1701, 4443, 8095];
var WARP_H3_GATEWAY_MS = 4e3;
function h3Gateways(inUse, random = Math.random) {
  const ports = WARP_H3_PORTS.filter((p) => !inUse?.endsWith(`:${p}`));
  const used = WARP_H3_ADDRESSES.indexOf(inUse?.split(":")[0] ?? "");
  const first = used >= 0 ? 1 - used : random() < 0.5 ? 0 : 1;
  return [first, 1 - first].map((i) => `${WARP_H3_ADDRESSES[i]}:${ports.splice(Math.floor(random() * ports.length), 1)[0]}`);
}
function takesGateway(method) {
  return method === "h2" || method === "h2-fragment" || method === "h2-hidden";
}
var SNI_SCREEN_MS = 4e3;
var SNI_SCREEN_PARALLEL = 16;
var SNI_FINDER_PARALLEL = 6;
var SNI_FINDER_NAME_MS = 3e4;
var SNI_FINDER_ENOUGH = 4;
var SNI_BACKGROUND_PARALLEL = 2;
var SNI_BACKGROUND_SCREEN = 4;
var SNI_HOPELESS_AFTER = 6;
var SNI_HOPELESS_WAIT_MS = 3 * 60 * 60 * 1e3;
var SNI_FINDER_MS = 8 * 60 * 1e3;
var SNI_FINDER_MIN = 10;
var WARP_TEST_ADDRESS = "162.159.198.1";
var WARP_TEST_UDP_MS = 4e4;
var WARP_TEST_NAME_MS = 45e3;
var WARP_TEST_HIDDEN_MS = 2e4;
var WARP_TEST_PROBE_MS = 3e4;
var WARP_TEST_PROBE_EVERY_MS = 5e3;
var WARP_TEST_PARALLEL = 4;
var WARP_TEST_ADDRESS6 = "2606:4700:103::1";
var SNI_WAY_GIVE_UP = 6;
function orderSniWays(ways, tally) {
  const works = ways.some((w) => tally[w].ok > 0);
  return ways.filter((w) => !works || tally[w].ok > 0 || tally[w].bad < SNI_WAY_GIVE_UP).sort((a, b) => Number(tally[b].ok > 0) - Number(tally[a].ok > 0) || tally[a].bad - tally[b].bad);
}
function sniVerdict(answers2) {
  return answers2[answers2.length - 1] && answers2.filter((ok) => !ok).length <= 1 ? "works" : "cut";
}
function isHostName(name) {
  return /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(name);
}
function masqueSni(state) {
  return state.sni && isHostName(state.sni) ? state.sni : state.sniWorking?.[0] ?? MASQUE_SNIS[0];
}
function masqueSniOrder(state) {
  return [.../* @__PURE__ */ new Set([...state.sniWorking ?? [], ...MASQUE_SNIS])];
}
var SNI_CUT_FORGET_MS = 6 * 60 * 60 * 1e3;
var SNI_RESERVE = 1;
var SNI_SEARCH_EVERY_MS = 30 * 60 * 1e3;
function sniRecentlyCut(state, name, now = Date.now()) {
  const at = state.sniCut?.[name];
  return !!at && now - at < SNI_CUT_FORGET_MS;
}
function cleanMasqueSnis(state, now = Date.now()) {
  return masqueSniOrder(state).filter((n) => !sniRecentlyCut(state, n, now));
}
function nextMasqueSni(current, state = {}, now = Date.now()) {
  const order = masqueSniOrder(state);
  const from = order.indexOf(current);
  for (let i = 1; i <= order.length; i++) {
    const name = order[(from + i + order.length) % order.length];
    if (name !== current && !sniRecentlyCut(state, name, now)) return name;
  }
  return order[(from + 1) % order.length];
}
function markSnis(state, cut, works = [], now = Date.now()) {
  const marks = Object.fromEntries(Object.entries(state.sniCut ?? {}).filter(([n, at]) => now - at < SNI_CUT_FORGET_MS && !works.includes(n)));
  for (const n of cut) marks[n] = now;
  return Object.keys(marks).length ? marks : void 0;
}
function sniRecentlyFailed(state, name, now) {
  const at = state.sniFailed?.[name];
  return !!at && now - at < SNI_CUT_FORGET_MS;
}
function markFailedSnis(state, failed, works = [], now = Date.now()) {
  const marks = Object.fromEntries(Object.entries(state.sniFailed ?? {}).filter(([n, at]) => now - at < SNI_CUT_FORGET_MS && !works.includes(n)));
  for (const n of failed) marks[n] = now;
  return Object.keys(marks).length ? marks : void 0;
}
function sniFinderNames(state, list3, own = [], now = Date.now()) {
  const all = dedupe([...masqueSniOrder(state), ...list3.length ? list3 : SNI_FINDER_POOL]);
  const rest = all.filter((n) => !MASQUE_SNIS.includes(n));
  const fresh = new Set(rest.filter((n) => !sniRecentlyCut(state, n, now) && !sniRecentlyFailed(state, n, now)));
  return dedupe([...own, ...fresh.size < SNI_FINDER_MIN ? all : all.filter((n) => fresh.has(n) || MASQUE_SNIS.includes(n))]);
}
var WARP_EARLY_DEATH_MS = 3 * 60 * 1e3;
function nameCutTunnel(t, now = Date.now()) {
  return !!t.sni && now - t.wonAt < WARP_EARLY_DEATH_MS && (!t.indirect || !!t.stalled);
}
var WARP_STALLED = /edge accepts control but drops traffic|keepalive ping failed/;
var WARP_STALLS_TO_SWITCH = 2;
var WARP_STALL_WINDOW_MS = 12e4;
var METHOD_ARGS = {
  // WireGuard inside a MASQUE (HTTP/2) tunnel. Its WireGuard account is made from inside WARP,
  // so it needs no direct access to the WARP API, and Cloudflare gives it a foreign exit.
  gool: ["--gool", "--h2", "-4"],
  "gool-h3": ["--gool", "--h3", "-4"],
  // A MASQUE tunnel inside a MASQUE one. Its second account is made from inside the first.
  "mim-h2": ["--mim", "--h2", "-4"],
  mim: ["--mim", "--h3", "-4"],
  h3: ["--masque", "--h3", "-4"],
  h2: ["--masque", "--h2", "-4"],
  "h2-fragment": ["--masque", "--h2", "--fragment", "-4"],
  // Through bridge-hello.exe, which hides the server name (see hello.ts).
  "h2-hidden": ["--masque", "--h2", "-4"],
  "h2-ipv6": ["--masque", "--h2", "-6"],
  "h3-ipv6": ["--masque", "--h3", "-6"],
  wireguard: ["--wg", "-4"]
};
function warpArgs(method, port, configFile, peer, fresh = false, verifyGateway = false, psiphon, sni = MASQUE_SNIS[0], handoff, upstreamPort) {
  const via = handoff && method === "h3" ? handoff : void 0;
  return [
    ...METHOD_ARGS[method],
    // A saved gateway: no scan. For the two-hop methods it is the outer hop.
    ...peer ? [method === "mim" || method === "mim-h2" ? "--mim-outer" : "--peer", peer] : [],
    // The server name in MASQUE's ClientHello (see MASQUE_SNIS). WireGuard has none.
    ...method === "wireguard" ? [] : ["--masque-sni", sni],
    // A gateway from someone else's link has to prove it really is Cloudflare's.
    ...verifyGateway ? ["--tls-verify"] : [],
    // Stop at the first gateway that passes real traffic: connecting fast matters more here. With
    // two hops, "verified" keeps them in separate ranges, which is what moves the exit address.
    "--scan",
    prefersForeignExit(method) ? "verified" : "turbo",
    // The last working gateway is one file shared by every method; "Find configs" ignores it
    // so each method proves a gateway of its own.
    fresh ? "--no-quick-reconnect" : "--quick-reconnect",
    "--bind",
    `127.0.0.1:${port}`,
    "--config",
    configFile,
    // Two hops are there for the foreign exit, so they refuse an Iranian one and look again. The
    // others take what they get: from Iran that is almost always an address Cloudflare
    // registers in Iran (the traffic still leaves abroad, so filtering is bypassed).
    ...prefersForeignExit(method) ? ["--exit-loc", "!IR"] : [],
    // Psiphon inside the tunnel, on a port of its own: aether -> WARP -> Psiphon -> the internet.
    ...psiphon ? ["--psiphon", "--psiphon-bin", psiphon.bin, "--psiphon-bind", `127.0.0.1:${psiphon.port}`, ...psiphon.region ? ["--psiphon-region", psiphon.region] : []] : [],
    // Full speed abroad: only the handshake goes through Psiphon in `region`; Aether then refuses
    // an exit anywhere else by itself (its --exit-loc follows the region).
    ...via && "region" in via && !psiphon ? ["--handshake-via", via.region, "--psiphon-bin", via.bin] : [],
    // The same through a proxy that already runs here (Firefox VPN), and the whole tunnel through one.
    ...via && "proxyPort" in via ? ["--handshake-via", `socks5://127.0.0.1:${via.proxyPort}`] : [],
    ...upstreamPort ? ["--upstream", `socks5://127.0.0.1:${upstreamPort}`] : []
  ];
}
var WARP_FIREFOX_PEERS = ["162.159.198.2:443", "162.159.198.1:8443", "162.159.198.2:500"];
var WARP_FIREFOX_COUNTRY = "DE";
var WARP_FIREFOX_CONNECT_MS = 4e4;
var WARP_FIREFOX_TUNNEL_MS = 15e3;
var WARP_FIREFOX_REST_MS = 5 * 60 * 1e3;
var WARP_CUTS_TO_AVOID = 2;
var WARP_CUTS_WINDOW_MS = 10 * 60 * 1e3;
function psiphonArgs(port, proxyPort, data, bin, region) {
  return ["--psiphon-only", "--bind", `127.0.0.1:${port}`, ...proxyPort ? ["--upstream", `socks5://127.0.0.1:${proxyPort}`] : [], "--psiphon-bin", bin, "--psiphon-dir", data, "--config", `${data}.toml`, ...region ? ["--psiphon-region", region] : []];
}
function prefersForeignExit(method) {
  return method === "gool" || method === "gool-h3" || method === "mim" || method === "mim-h2";
}
var WARP_WAY_PROVEN_MS = 6e4;
var WARP_WAY_MS = 1e4;
var WARP_NETWORKS_MAX = 12;
function knownWay(state, net, methods, now = Date.now()) {
  const way = net ? state.networks?.[net] : void 0;
  if (!way?.peer || !way.name) return void 0;
  if (way.firefox) return void 0;
  if (!methods.includes(way.method)) return void 0;
  if (!showsServerName(way.method)) return way;
  if (sniRecentlyCut(state, way.name, now)) return void 0;
  return state.sniChosen && masqueSni(state) !== way.name ? void 0 : way;
}
function rememberWay(state, net, way) {
  const kept = Object.entries(state.networks ?? {}).filter(([n]) => n !== net).sort(([, a], [, b]) => b.at - a.at).slice(0, WARP_NETWORKS_MAX - 1);
  return { ...state, networks: Object.fromEntries([[net, way], ...kept]) };
}
function forgetWay(state, net) {
  if (!net || !state.networks?.[net]) return state;
  return { ...state, networks: Object.fromEntries(Object.entries(state.networks).filter(([n]) => n !== net)) };
}
var SPARE_AFTER_MS = 5e3;
var SPARE_FIRST_CHECK_MS = 1e4;
var SPARE_CHECK_MS = 6e4;
var SPARE_CONNECT_MS = 4e4;
var SPARE_WAIT_MAX_MS = 15 * 60 * 1e3;
var SPARE_AGAIN_MS = 2e3;
var SPARE_RESCUE_MS = 15e3;
var WARP_RESCUE_MS = 3e4;
var SPARE_AFTER_FAILING_MS = 5e3;
function spareMethods(used, allowed) {
  if (used === "wireguard") return ["h2-hidden", "h3", "h2"].filter((m) => allowed.includes(m));
  return dedupe([...allowed.includes("h2-hidden") ? ["h2-hidden"] : [], used]);
}
function steadyFirst(ways, cuts, now = Date.now()) {
  const bad = (w) => cutOften(w, cuts, now);
  return [...ways.filter((w) => !bad(w)), ...ways.filter(bad)];
}
function cutOften(method, cuts, now = Date.now()) {
  return (cuts.get(method) ?? []).filter((t) => now - t < WARP_CUTS_WINDOW_MS).length >= WARP_CUTS_TO_AVOID;
}
function rescueMethods(used, allowed) {
  return dedupe([...spareMethods(used, allowed), ...["h2", "h3", "wireguard"].filter((m) => m !== used && allowed.includes(m))]);
}
function fastWay(state, net) {
  const f = state.fast;
  if (f?.net && net && f.net !== net) return void 0;
  return f && f.peer && f.name === masqueSni(state) && WARP_METHODS.some((m) => m.id === f.method) ? f : void 0;
}
var SPEED_FIND_NAMES = 3;
var SPEED_FIND_MEASURE = { streams: 4, durationMs: 8e3, warmupMs: 2e3, maxBytes: 25e6 };
var SPEED_FIND_HOLD_MS = 3e4;
var SPEED_FIND_AGAIN = 2;
function speedFindTries(names, wireguard = false) {
  const once = ["h2-hidden", "h3", ...wireguard ? ["wireguard"] : []];
  const list3 = names.slice(0, SPEED_FIND_NAMES);
  return list3.flatMap((name, i) => [
    { method: "h2", name, state: "waiting" },
    { method: "h2-fragment", name, state: "waiting" },
    ...i === 0 ? once.map((method) => ({ method, name, state: "waiting" })) : []
  ]);
}
function fastestTry(tries) {
  return tries.filter((x) => x.state === "ok" && !!x.peer && (x.mbps ?? 0) > 0).sort((a, b) => (b.mbps ?? 0) - (a.mbps ?? 0))[0];
}
var WARP_STATE_FILE = "bridge-warp-state.json";
var GOOL_RETRY_MS = 30 * 60 * 1e3;
var H3_RETRY_MS = 6 * 60 * 60 * 1e3;
function waitForGool(state, now = Date.now()) {
  return !state.goolMissedAt || now - state.goolMissedAt >= GOOL_RETRY_MS;
}
function waitForH3(state, now = Date.now()) {
  return !state.h3MissedAt || now - state.h3MissedAt >= H3_RETRY_MS;
}
var WARP_REGISTER_TRIES = [
  // The fragment splits the ClientHello whose server name the firewall looks for.
  { label: "directly, with TLS fragment", args: ["--fragment"], timeoutMs: 15e4 },
  { label: "through your own server", args: [], via: true, timeoutMs: 9e4 },
  { label: "directly", args: [], timeoutMs: 12e4 }
];
function warpRegisterArgs(configFile, extra = [], upstreamPort, which = "masque") {
  return ["--register", which, ...extra, ...upstreamPort ? ["--upstream", `socks5://127.0.0.1:${upstreamPort}`] : [], "--config", configFile];
}
function parseWarpLine(line) {
  const m = line.match(/^\[\S+\s+(TRACE|DEBUG|INFO|WARN|ERROR)\s+[^\]]*\]\s*(.*)$/);
  if (!m) return { level: /error|failed|panic/i.test(line) ? "warn" : "info", text: line.trim() };
  return { level: m[1] === "ERROR" ? "error" : m[1] === "WARN" ? "warn" : "info", text: m[2] };
}
function warpReady(text, port) {
  return text.includes(`socks5 server listening on 127.0.0.1:${port}`);
}
function warpExitCountry(text) {
  return text.match(/\bexit: \S+, ([A-Z]{2}) via /)?.[1];
}
function warpGateway(text) {
  return text.match(/using cloudflare edge (\S+:\d+)/)?.[1] ?? text.match(/masque-in-masque ready: (\S+:\d+) \(outer\)/)?.[1];
}
var WARP_EXIT_REFUSED = /exit location [A-Z]{2} rejected/;
var WARP_MAX_EXIT_REFUSED = 5;
var WARP_NO_IPV6 = /host has no IPv6 route/;

// src/main/xray.ts
var XrayLinkError = class extends Error {
};
function truthy(v) {
  return v === "1" || v === "true";
}
function list(v) {
  const items = (v || "").split(",").map((s) => s.trim()).filter(Boolean);
  return items.length ? items : void 0;
}
function clean(o) {
  for (const k of Object.keys(o)) if (o[k] === void 0 || o[k] === "" || o[k] === null) delete o[k];
  return o;
}
function buildStream(p) {
  const type = (p.type || "raw").toLowerCase();
  const stream = {};
  switch (type) {
    case "raw":
    case "tcp":
    case "":
      stream.method = "raw";
      if ((p.headerType || "").toLowerCase() === "http") {
        stream.rawSettings = {
          header: { type: "http", request: clean({ path: list(p.path) || ["/"], headers: p.host ? { Host: list(p.host) } : void 0 }) }
        };
      }
      break;
    case "xhttp":
    case "splithttp": {
      stream.method = "xhttp";
      const xhttp = clean({ host: p.host || void 0, path: p.path || "/", mode: p.mode || "auto" });
      if (p.extra) {
        try {
          xhttp.extra = JSON.parse(p.extra);
        } catch {
        }
      }
      stream.xhttpSettings = xhttp;
      break;
    }
    case "ws":
    case "websocket":
      stream.method = "websocket";
      stream.wsSettings = clean({ path: p.path || "/", host: p.host || void 0 });
      break;
    case "httpupgrade":
      stream.method = "httpupgrade";
      stream.httpupgradeSettings = clean({ path: p.path || "/", host: p.host || void 0 });
      break;
    case "grpc":
      stream.method = "grpc";
      stream.grpcSettings = clean({ serviceName: p.serviceName || p.path || void 0, authority: p.authority || void 0, multiMode: p.mode === "multi" || void 0 });
      break;
    case "kcp":
    case "mkcp":
      stream.method = "mkcp";
      stream.kcpSettings = clean({ seed: p.seed || void 0 });
      break;
    default:
      throw new XrayLinkError(`Transport "${type}" is not supported`);
  }
  const security = (p.security || "none").toLowerCase();
  if (security === "tls") {
    stream.security = "tls";
    stream.tlsSettings = clean({
      serverName: p.sni || p.host || void 0,
      fingerprint: p.fp || "chrome",
      alpn: list(p.alpn),
      allowInsecure: p.insecure || void 0
    });
  } else if (security === "reality") {
    if (!p.pbk) throw new XrayLinkError("REALITY link is missing pbk (public key)");
    stream.security = "reality";
    stream.realitySettings = clean({
      serverName: p.sni || void 0,
      // REALITY needs uTLS, so Xray's "unsafe" (plain Go TLS) is not allowed here.
      fingerprint: p.fp && p.fp !== "unsafe" ? p.fp : "chrome",
      password: p.pbk,
      shortId: p.sid || void 0,
      spiderX: p.spx || void 0,
      mldsa65Verify: p.pqv || void 0
    });
  }
  return stream;
}
function urlParts(link) {
  const url = new URL("http" + link.slice(link.indexOf("://")));
  return {
    user: decodeURIComponent(url.username),
    pass: decodeURIComponent(url.password),
    host: url.hostname.replace(/^\[|\]$/g, ""),
    port: Number(url.port || 443),
    params: url.searchParams
  };
}
function streamFromParams(params, defaults = {}) {
  const g = (k) => params.get(k);
  const stream = baseStream(g, defaults);
  try {
    const mask = JSON.parse(g("fm") || "null");
    if (mask && typeof mask === "object") stream.finalmask = mask;
  } catch {
  }
  return stream;
}
function baseStream(g, defaults) {
  return buildStream({
    type: g("type"),
    security: g("security") ?? defaults.security,
    sni: g("sni") || g("peer"),
    fp: g("fp"),
    alpn: g("alpn"),
    insecure: truthy(g("allowInsecure")) || truthy(g("insecure")),
    pbk: g("pbk"),
    sid: g("sid"),
    spx: g("spx"),
    pqv: g("pqv"),
    host: g("host"),
    path: g("path"),
    mode: g("mode"),
    extra: g("extra"),
    serviceName: g("serviceName"),
    authority: g("authority"),
    headerType: g("headerType"),
    seed: g("seed")
  });
}
function linkToXray(link) {
  const scheme = link.slice(0, link.indexOf("://")).toLowerCase();
  switch (scheme) {
    case "vless": {
      const u = urlParts(link);
      if (!u.user) throw new XrayLinkError("VLESS link is missing the UUID");
      const encryption = u.params.get("encryption") || "none";
      const stream = streamFromParams(u.params);
      return {
        protocol: "vless",
        settings: clean({ address: u.host, port: u.port, id: u.user, encryption, flow: u.params.get("flow") || void 0 }),
        streamSettings: stream
      };
    }
    case "trojan": {
      const u = urlParts(link);
      if (!u.user) throw new XrayLinkError("Trojan link is missing the password");
      return {
        protocol: "trojan",
        settings: { address: u.host, port: u.port, password: u.user },
        streamSettings: streamFromParams(u.params, { security: "tls" })
      };
    }
    case "vmess": {
      const j = JSON.parse(decodeBase64(link.slice("vmess://".length)));
      const s = (k) => j[k] === void 0 || j[k] === null ? "" : String(j[k]);
      if (!s("add") || !s("id")) throw new XrayLinkError("VMess link is missing address or id");
      return {
        protocol: "vmess",
        settings: { address: s("add"), port: Number(s("port") || 443), id: s("id"), security: s("scy") || "auto" },
        streamSettings: buildStream({
          type: s("net"),
          security: s("tls"),
          sni: s("sni"),
          fp: s("fp"),
          alpn: s("alpn"),
          host: s("host"),
          path: s("path"),
          serviceName: s("path"),
          headerType: s("type"),
          mode: s("mode")
        })
      };
    }
    default:
      throw new XrayLinkError(`${scheme}:// links are not handled by the Xray core in Bridge`);
  }
}
function xrayServer(o) {
  return { host: String(o.settings?.address ?? ""), port: Number(o.settings?.port ?? 0) };
}
function xrayWithServerIp(o, ip) {
  const host = o.settings?.address;
  if (typeof host !== "string" || host === ip) return o;
  const out = structuredClone(o);
  out.settings.address = ip;
  const st = out.streamSettings || {};
  if (st.security === "tls") st.tlsSettings = { serverName: host, ...st.tlsSettings };
  keepHost(st, host);
  return out;
}
function keepHost(st, host) {
  for (const key of ["wsSettings", "httpupgradeSettings", "xhttpSettings"]) {
    if (st[key] && !st[key].host) st[key].host = host;
  }
}
function needsRelay(o) {
  if (o.streamSettings?.security) return false;
  if (o.protocol === "vless") return (o.settings?.encryption || "none") === "none";
  return o.protocol === "trojan";
}
function buildXrayConfig(entries, logLevel = "warning", bindInterface) {
  const bind = (o) => bindInterface ? { ...o, streamSettings: { ...o.streamSettings, sockopt: { ...o.streamSettings?.sockopt, interface: bindInterface } } } : o;
  const throughTags = /* @__PURE__ */ new Map();
  const via = (o, through) => {
    if (!through) return bind(o);
    if (!throughTags.has(through)) throughTags.set(through, `through-${throughTags.size}`);
    return { ...o, streamSettings: { ...o.streamSettings, sockopt: { ...o.streamSettings?.sockopt, dialerProxy: throughTags.get(through) } } };
  };
  const inbounds = [];
  const outbounds = [];
  const rules = [];
  entries.forEach((e, i) => {
    inbounds.push({ tag: `in-${i}`, listen: "127.0.0.1", port: e.port, protocol: "socks", settings: { auth: "noauth", udp: true } });
    rules.push({ inboundTag: [`in-${i}`], outboundTag: `out-${i}` });
    const o = structuredClone(e.outbound);
    if (!e.relayPort) {
      outbounds.push({ ...via(o, e.through), tag: `out-${i}` });
      return;
    }
    const { host, port } = xrayServer(o);
    o.settings.address = "127.0.0.1";
    o.settings.port = e.relayPort;
    keepHost(o.streamSettings ??= {}, host);
    outbounds.push({ ...o, tag: `out-${i}` });
    inbounds.push({ tag: `relay-in-${i}`, listen: "127.0.0.1", port: e.relayPort, protocol: "dokodemo-door", settings: { address: host, port, network: "tcp,udp" } });
    outbounds.push(via({ tag: `relay-out-${i}`, protocol: "freedom" }, e.through));
    rules.push({ inboundTag: [`relay-in-${i}`], outboundTag: `relay-out-${i}` });
  });
  for (const [port, tag] of throughTags) outbounds.push({ tag, protocol: "socks", settings: { servers: [{ address: "127.0.0.1", port }] } });
  return { log: { loglevel: logLevel }, inbounds, outbounds, routing: { rules } };
}

// src/main/parser.ts
var UnsupportedLinkError = class extends Error {
};
var FINGERPRINTS = /* @__PURE__ */ new Set(["chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"]);
function normalizeOutbound(outbound) {
  const tls = outbound.tls;
  const fp = tls?.utls?.fingerprint;
  if (!tls?.utls || fp === void 0) return outbound;
  const fixed = FINGERPRINTS.has(fp.toLowerCase()) ? fp.toLowerCase() : "chrome";
  if (fixed === fp) return outbound;
  return { ...outbound, tls: { ...tls, utls: { ...tls.utls, fingerprint: fixed } } };
}
function decodeBase64(input) {
  let s = input.trim().replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  while (s.length % 4 !== 0) s += "=";
  return Buffer.from(s, "base64").toString("utf8");
}
function looksLikeBase64(s) {
  return /^[A-Za-z0-9+/=_-]+$/.test(s.replace(/\s+/g, ""));
}
function extractLinks(text) {
  const trimmed = text.trim();
  if (!trimmed) return [];
  if (/^[[{]/.test(trimmed)) return linksFromConfigFile(trimmed);
  let body = trimmed;
  if (!trimmed.includes("://") && looksLikeBase64(trimmed)) {
    try {
      body = decodeBase64(trimmed);
    } catch {
    }
    if (/^\s*[[{]/.test(body)) return linksFromConfigFile(body);
  }
  return body.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^[a-z0-9]+:\/\//i.test(l));
}
function describeLink(link) {
  const scheme = link.slice(0, link.indexOf("://")).toLowerCase();
  try {
    if (scheme === "vmess") {
      const j = JSON.parse(decodeBase64(link.slice("vmess://".length)));
      return { name: String(j.ps || j.add || "vmess"), kind: `vmess / ${j.net || "tcp"}` };
    }
    const hash = link.indexOf("#");
    const name = hash >= 0 ? safeDecode(link.slice(hash + 1)) : "";
    const query = new URLSearchParams(link.split("#")[0].split("?")[1] || "");
    const transport = query.get("type");
    const security = query.get("security");
    const kind = [scheme, transport, security && security !== "none" ? security : ""].filter(Boolean).join(" / ");
    return { name: name || link.split("@")[1]?.split(/[?#]/)[0] || scheme, kind };
  } catch {
    return { name: link.slice(0, 40), kind: scheme };
  }
}
function parseLink(link) {
  if (link.startsWith(WARP_SHARE_SCHEME)) return warpServerFromLink(link);
  let xray;
  let xrayError;
  try {
    xray = linkToXray(link);
  } catch (e) {
    xrayError = e;
  }
  try {
    return { ...parseSingBoxLink(link), engine: xray?.streamSettings?.finalmask ? "xray" : "sing-box", xray };
  } catch (e) {
    if (!(e instanceof UnsupportedLinkError) || !xray) {
      throw e instanceof UnsupportedLinkError && xrayError ? new UnsupportedLinkError(`${e.message}, and Xray can't run it either: ${xrayError.message}`) : e;
    }
    const { host, port } = xrayServer(xray);
    const { name } = describeLink(link);
    const protocol = link.slice(0, link.indexOf("://")).toLowerCase() === "ss" ? "shadowsocks" : link.slice(0, link.indexOf("://")).toLowerCase();
    return {
      id: (0, import_node_crypto2.randomUUID)(),
      name: name || `${host}:${port}`,
      protocol,
      server: host,
      port,
      link,
      // Placeholder: at connect time sing-box gets a SOCKS hop into xray.exe instead.
      outbound: { type: protocol, server: host, server_port: port },
      engine: "xray",
      xray,
      xrayOnly: true
    };
  }
}
function parseSingBoxLink(link) {
  const scheme = link.slice(0, link.indexOf("://")).toLowerCase();
  switch (scheme) {
    case "vless":
      return parseVless(link);
    case "vmess":
      return parseVmess(link);
    case "trojan":
      return parseTrojan(link);
    case "ss":
      return parseShadowsocks(link);
    case "hysteria2":
    case "hy2":
      return parseHysteria2(link);
    case "tuic":
      return parseTuic(link);
    default:
      throw new UnsupportedLinkError(`Unsupported link type: ${scheme}://`);
  }
}
function parseUrl(link) {
  const url = new URL("http" + link.slice(link.indexOf("://")));
  const host = url.hostname.replace(/^\[|\]$/g, "");
  const port = Number(url.port || 443);
  if (!host) throw new Error("Missing server address");
  return {
    user: decodeURIComponent(url.username),
    pass: decodeURIComponent(url.password),
    host,
    port,
    params: url.searchParams,
    name: safeDecode(url.hash.replace(/^#/, ""))
  };
}
function safeDecode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}
function truthy2(v) {
  return v === "1" || v === "true";
}
function list2(v) {
  if (!v) return void 0;
  const items = v.split(",").map((s) => s.trim()).filter(Boolean);
  return items.length ? items : void 0;
}
function compact(obj) {
  for (const k of Object.keys(obj)) if (obj[k] === void 0 || obj[k] === "") delete obj[k];
  return obj;
}
function buildTls(o) {
  const security = (o.security || "").toLowerCase();
  if (security !== "tls" && security !== "reality" && security !== "xtls") return void 0;
  const tls = compact({
    enabled: true,
    server_name: o.sni || o.fallbackSni,
    insecure: o.insecure || void 0,
    alpn: list2(o.alpn)
  });
  const fp = o.fp || (security === "reality" ? "chrome" : "");
  if (fp) tls.utls = { enabled: true, fingerprint: fp };
  if (security === "reality") {
    if (!o.publicKey) throw new Error("REALITY link is missing pbk (public key)");
    tls.reality = compact({ enabled: true, public_key: o.publicKey, short_id: o.shortId || void 0 });
  }
  return tls;
}
function buildTransport(o) {
  const type = (o.type || "tcp").toLowerCase();
  switch (type) {
    case "tcp":
    case "raw":
    case "":
      if ((o.headerType || "none").toLowerCase() === "http") {
        throw new UnsupportedLinkError("TCP with HTTP header camouflage (headerType=http) is Xray-only, not supported by the sing-box core");
      }
      return void 0;
    case "ws": {
      let path = o.path || "/";
      const t = { type: "ws" };
      const m = path.match(/[?&]ed=(\d+)/);
      if (m) {
        t.max_early_data = Number(m[1]);
        t.early_data_header_name = "Sec-WebSocket-Protocol";
        path = path.replace(/[?&]ed=\d+/, "").replace(/\?$/, "") || "/";
      }
      t.path = path;
      if (o.host) t.headers = { Host: o.host };
      return t;
    }
    case "grpc":
      return compact({ type: "grpc", service_name: o.serviceName || o.path || void 0 });
    case "http":
    case "h2":
      return compact({ type: "http", host: list2(o.host), path: o.path || void 0 });
    case "httpupgrade":
      return compact({ type: "httpupgrade", host: o.host || void 0, path: o.path || void 0 });
    default:
      throw new UnsupportedLinkError(`Transport "${type}" is not supported by the sing-box core`);
  }
}
function profile(protocol, link, name, server, port, outbound) {
  return {
    id: (0, import_node_crypto2.randomUUID)(),
    name: name || `${server}:${port}`,
    protocol,
    server,
    port,
    link,
    outbound: normalizeOutbound(outbound)
  };
}
function parseVless(link) {
  const u = parseUrl(link);
  const p = u.params;
  if (!u.user) throw new Error("VLESS link is missing the UUID");
  const encryption = (p.get("encryption") || "none").toLowerCase();
  if (encryption !== "none") throw new UnsupportedLinkError(`VLESS Encryption ("${encryption.split(".")[0]}") is Xray-only, not supported by the sing-box core`);
  const outbound = compact({
    type: "vless",
    server: u.host,
    server_port: u.port,
    uuid: u.user,
    flow: p.get("flow") || void 0,
    // Bridge's own mark on a server it made on Cloudflare, which passes no UDP (see cloudflare.ts).
    network: p.get("tcpOnly") === "1" ? "tcp" : void 0,
    tls: buildTls({
      security: p.get("security"),
      sni: p.get("sni"),
      fp: p.get("fp"),
      alpn: p.get("alpn"),
      insecure: truthy2(p.get("allowInsecure")) || truthy2(p.get("insecure")),
      publicKey: p.get("pbk"),
      shortId: p.get("sid"),
      fallbackSni: p.get("host") || void 0
    }),
    transport: buildTransport({
      type: p.get("type"),
      host: p.get("host"),
      path: p.get("path"),
      serviceName: p.get("serviceName"),
      headerType: p.get("headerType")
    })
  });
  return profile("vless", link, u.name, u.host, u.port, outbound);
}
function parseVmess(link) {
  const raw = link.slice("vmess://".length);
  let j;
  try {
    j = JSON.parse(decodeBase64(raw));
  } catch {
    throw new Error("VMess link is not valid base64 JSON");
  }
  const s = (k) => j[k] === void 0 || j[k] === null ? "" : String(j[k]);
  const server = s("add");
  const port = Number(s("port") || 443);
  if (!server || !s("id")) throw new Error("VMess link is missing address or id");
  const outbound = compact({
    type: "vmess",
    server,
    server_port: port,
    uuid: s("id"),
    security: s("scy") || "auto",
    alter_id: Number(s("aid") || 0),
    tls: buildTls({
      security: s("tls"),
      sni: s("sni"),
      fp: s("fp"),
      alpn: s("alpn"),
      insecure: truthy2(s("allowInsecure")) || truthy2(s("skip-cert-verify")),
      fallbackSni: s("host") || void 0
    }),
    transport: buildTransport({
      type: s("net"),
      host: s("host"),
      path: s("path"),
      serviceName: s("path"),
      headerType: s("type")
    })
  });
  return profile("vmess", link, s("ps"), server, port, outbound);
}
function parseTrojan(link) {
  const u = parseUrl(link);
  const p = u.params;
  if (!u.user) throw new Error("Trojan link is missing the password");
  const outbound = compact({
    type: "trojan",
    server: u.host,
    server_port: u.port,
    password: u.user,
    tls: buildTls({
      // Trojan is always TLS unless the link explicitly says otherwise.
      security: p.get("security") || "tls",
      sni: p.get("sni") || p.get("peer"),
      fp: p.get("fp"),
      alpn: p.get("alpn"),
      insecure: truthy2(p.get("allowInsecure")) || truthy2(p.get("insecure")),
      publicKey: p.get("pbk"),
      shortId: p.get("sid"),
      fallbackSni: u.host
    }),
    transport: buildTransport({
      type: p.get("type"),
      host: p.get("host"),
      path: p.get("path"),
      serviceName: p.get("serviceName"),
      headerType: p.get("headerType")
    })
  });
  return profile("trojan", link, u.name, u.host, u.port, outbound);
}
function parseShadowsocks(link) {
  let rest = link.slice("ss://".length);
  let name = "";
  const hashAt = rest.indexOf("#");
  if (hashAt >= 0) {
    name = safeDecode(rest.slice(hashAt + 1));
    rest = rest.slice(0, hashAt);
  }
  let query = "";
  const qAt = rest.indexOf("?");
  if (qAt >= 0) {
    query = rest.slice(qAt + 1);
    rest = rest.slice(0, qAt).replace(/\/$/, "");
  }
  if (!rest.includes("@")) rest = decodeBase64(rest);
  const at = rest.lastIndexOf("@");
  if (at < 0) throw new Error("Shadowsocks link is malformed");
  let userinfo = rest.slice(0, at);
  const hostPort = rest.slice(at + 1);
  userinfo = safeDecode(userinfo);
  if (!userinfo.includes(":")) userinfo = decodeBase64(userinfo);
  const colon = userinfo.indexOf(":");
  const method = userinfo.slice(0, colon);
  const password = userinfo.slice(colon + 1);
  const hp = hostPort.match(/^\[?([^\]]+?)\]?:(\d+)$/);
  if (!hp || !method) throw new Error("Shadowsocks link is malformed");
  const server = hp[1];
  const port = Number(hp[2]);
  const outbound = { type: "shadowsocks", server, server_port: port, method, password };
  const plugin = new URLSearchParams(query).get("plugin");
  if (plugin) {
    const [pluginName, ...opts] = plugin.split(";");
    const supported = { "obfs-local": "obfs-local", "simple-obfs": "obfs-local", "v2ray-plugin": "v2ray-plugin" };
    if (!supported[pluginName]) throw new UnsupportedLinkError(`Shadowsocks plugin "${pluginName}" is not supported`);
    outbound.plugin = supported[pluginName];
    outbound.plugin_opts = opts.join(";");
  }
  return profile("shadowsocks", link, name, server, port, outbound);
}
function parseHysteria2(link) {
  const u = parseUrl(link);
  const p = u.params;
  const password = u.pass ? `${u.user}:${u.pass}` : u.user;
  const outbound = compact({
    type: "hysteria2",
    server: u.host,
    server_port: u.port,
    password: password || void 0,
    tls: compact({
      enabled: true,
      server_name: p.get("sni") || u.host,
      insecure: truthy2(p.get("insecure")) || void 0,
      alpn: list2(p.get("alpn")) || ["h3"]
    })
  });
  const obfs = p.get("obfs");
  if (obfs && obfs !== "none") {
    outbound.obfs = { type: obfs, password: p.get("obfs-password") || "" };
  }
  const mport = p.get("mport");
  if (mport) outbound.server_ports = mport.split(",").map((r) => r.replace("-", ":"));
  return profile("hysteria2", link, u.name, u.host, u.port, outbound);
}
function parseTuic(link) {
  const u = parseUrl(link);
  const p = u.params;
  if (!u.user) throw new Error("TUIC link is missing the UUID");
  const outbound = compact({
    type: "tuic",
    server: u.host,
    server_port: u.port,
    uuid: u.user,
    password: u.pass || void 0,
    congestion_control: p.get("congestion_control") || void 0,
    udp_relay_mode: p.get("udp_relay_mode") || void 0,
    tls: compact({
      enabled: true,
      server_name: p.get("sni") || u.host,
      insecure: truthy2(p.get("allow_insecure")) || truthy2(p.get("insecure")) || void 0,
      alpn: list2(p.get("alpn")) || ["h3"]
    })
  });
  return profile("tuic", link, u.name, u.host, u.port, outbound);
}

// src/shared/lan.ts
var LAN_USER = "bridge";
function lanPort(settings) {
  return settings.mixedPort < 65535 ? settings.mixedPort + 1 : settings.mixedPort - 1;
}

// src/shared/sites.ts
var SITE_FAKE_RANGE = "198.18.0.0/15";
var SITE_COMPANIONS = {
  "youtube.com": ["youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "youtube-nocookie.com", "youtubei.googleapis.com"],
  "instagram.com": ["cdninstagram.com", "fbcdn.net"],
  "facebook.com": ["fbcdn.net", "fb.com", "messenger.com"],
  "x.com": ["twitter.com", "twimg.com", "t.co"],
  "twitter.com": ["x.com", "twimg.com", "t.co"],
  "discord.com": ["discord.gg", "discordapp.com", "discordapp.net", "discord.media"],
  "twitch.tv": ["ttvnw.net", "jtvnw.net", "twitchcdn.net"],
  "spotify.com": ["scdn.co", "spotifycdn.com"],
  "telegram.org": ["t.me", "telegram.me", "telesco.pe"],
  "whatsapp.com": ["whatsapp.net", "wa.me"],
  "reddit.com": ["redd.it", "redditmedia.com", "redditstatic.com"]
};
function siteDomains(sites) {
  return [...new Set(sites.flatMap((s) => [s, ...SITE_COMPANIONS[s] ?? []]))];
}

// src/main/config.ts
var SITES_INBOUND = "sites-in";
var TCP_ONLY_MODE = "tcp-only";
var NORMAL_MODE = "rule";
var NO_SITE = "no-site.invalid";
function writeSiteRuleSet(dir, domains) {
  (0, import_node_fs.mkdirSync)(dir, { recursive: true });
  const text = JSON.stringify({ version: 3, rules: [{ domain_suffix: domains.length ? domains : [NO_SITE] }] }, null, 2);
  const file = (0, import_node_path.join)(dir, "sites-proxy.json");
  if (!(0, import_node_fs.existsSync)(file) || (0, import_node_fs.readFileSync)(file, "utf8") !== text) (0, import_node_fs.writeFileSync)(file, text);
}
function appsInbound(slot) {
  return `apps-in-${slot}`;
}
function serverTag(id) {
  return `server-${id}`;
}
var SPEED_TEST_PORTS = { first: 45800, last: 45899 };
var DEFAULT_TUN_MTU = 9e3;
var APP_ACTIONS = ["block", "direct", "other", "proxy"];
var NEVER_MATCH = "^:no-app:$";
function withServerIp(outbound, ip) {
  const host = outbound.server;
  if (typeof host !== "string" || host === ip) return outbound;
  const o = structuredClone(outbound);
  o.server = ip;
  if (o.tls?.enabled && !o.tls.server_name) o.tls.server_name = host;
  const t = o.transport;
  if (t?.type === "ws" && !t.headers?.Host) t.headers = { ...t.headers, Host: host };
  if (t?.type === "http" && !t.host) t.host = [host];
  if (t?.type === "httpupgrade" && !t.host) t.host = host;
  return o;
}
var escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
function processPathRegex(path) {
  const parts = path.split("\\");
  const exe = escapeRegex(parts.pop() || "");
  const dirs = parts.map((dir) => dir.split(/\d+(?:\.\d+)+/).map(escapeRegex).join("[0-9.]+"));
  return "(?i)^" + [...dirs, exe].join("\\\\") + "$";
}
function appRule(rules, action) {
  return rules.filter((r) => r.enabled && r.action === action).map((r) => processPathRegex(r.path));
}
function appRuleSetPath(dir, action) {
  return (0, import_node_path.join)(dir, `apps-${action}.json`);
}
function writeAppRuleSets(dir, rules) {
  (0, import_node_fs.mkdirSync)(dir, { recursive: true });
  for (const action of APP_ACTIONS) {
    const paths = appRule(rules, action);
    const text = JSON.stringify({ version: 3, rules: [{ process_path_regex: paths.length ? paths : [NEVER_MATCH] }] }, null, 2);
    const file = appRuleSetPath(dir, action);
    if (!(0, import_node_fs.existsSync)(file) || (0, import_node_fs.readFileSync)(file, "utf8") !== text) (0, import_node_fs.writeFileSync)(file, text);
  }
}
function buildDns(o, useTun, iranRules) {
  const local = o.dnsRelayPort ? { type: "tcp", tag: "dns-local", server: "127.0.0.1", server_port: o.dnsRelayPort } : o.localDns ? { type: o.localDns.type, tag: "dns-local", server: o.localDns.server } : { type: "local", tag: "dns-local" };
  const rules = [{ clash_mode: TCP_ONLY_MODE, query_type: ["HTTPS"], action: "predefined", rcode: "NOERROR" }];
  if (o.settings.bypassIran) {
    rules.push({ domain_suffix: [".ir"], server: "dns-local" });
    if (iranRules) rules.push({ rule_set: ["geosite-ir"], server: "dns-local" });
  }
  const servers = [local];
  if (useTun && o.settings.dnsMode === "fakeip") {
    servers.push({ type: "fakeip", tag: "dns-fake", inet4_range: SITE_FAKE_RANGE });
    rules.push({ query_type: ["A", "AAAA"], server: "dns-fake" });
  } else if (o.redirect && o.dnsListen) {
    servers.push({ type: "fakeip", tag: "dns-fake", inet4_range: SITE_FAKE_RANGE });
    rules.unshift({ rule_set: ["sites-proxy"], query_type: ["A", "AAAA"], server: "dns-fake", rewrite_ttl: 1 });
  }
  return { servers, rules, final: "dns-local", strategy: "ipv4_only", optimistic: { enabled: true, timeout: "1h" } };
}
function buildConfig(o) {
  const { settings } = o;
  const useTun = usesTun(settings.mode) && !o.redirect;
  const iranRules = settings.bypassIran && o.rulesDir;
  writeAppRuleSets(o.appRulesDir, o.appRules);
  writeSiteRuleSet(o.appRulesDir, o.sites ?? []);
  const inbounds = [
    { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: settings.mixedPort }
  ];
  if (o.lanListen) {
    const users = settings.lanPassword ? [{ username: LAN_USER, password: settings.lanPassword }] : void 0;
    inbounds.push({ type: "mixed", tag: "lan-in", listen: o.lanListen, listen_port: lanPort(settings), ...users ? { users } : {} });
  }
  if (o.probePort) inbounds.push({ type: "socks", tag: "probe-in", listen: "127.0.0.1", listen_port: o.probePort });
  if (o.redirect) {
    const users = [{ username: o.redirect.user, password: o.redirect.password }];
    inbounds.push(
      ...o.redirect.ports.map((port, i) => ({ type: "socks", tag: appsInbound(i), listen: "127.0.0.1", listen_port: port, users })),
      { type: "socks", tag: SITES_INBOUND, listen: "127.0.0.1", listen_port: o.redirect.sitesPort, users },
      { type: "socks", tag: "block-in", listen: "127.0.0.1", listen_port: o.redirect.blockPort, users }
    );
  }
  if (o.dnsListen) inbounds.push({ type: "direct", tag: "dns-in", listen: o.dnsListen.address, listen_port: o.dnsListen.port });
  if (useTun) {
    inbounds.unshift({
      type: "tun",
      tag: "tun-in",
      interface_name: "Bridge",
      address: o.noIpv6 ? ["172.19.0.1/30"] : ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      mtu: settings.tunMtu >= 1280 && settings.tunMtu <= DEFAULT_TUN_MTU ? settings.tunMtu : DEFAULT_TUN_MTU,
      auto_route: true,
      // Two half routes instead of a default route (OpenVPN's "def1" trick): they are more
      // specific, so all traffic still enters the TUN, but Windows' real default route stays
      // on Wi-Fi / Ethernet. Tools that look up "the" default route to find the internet
      // (EZConnect / WireSock, WireGuard clients) then still find the real adapter instead of
      // Bridge's gateway-less tunnel; with a 0.0.0.0/0 route they failed to connect.
      route_address: o.noIpv6 ? ["0.0.0.0/1", "128.0.0.0/1"] : ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
      // Strict mode blocks port 53 outside the adapter, so without DNS-over-HTTPS Direct apps couldn't resolve names.
      strict_route: settings.strictRoute && o.localDns?.type === "https",
      stack: settings.tunStack
    });
  }
  const routeRules = [
    // Before sniffing: only there does the VPN adapter answer "port unreachable" instead of going silent.
    ...useTun ? [
      {
        type: "logical",
        mode: "and",
        rules: [
          { clash_mode: TCP_ONLY_MODE, inbound: ["tun-in"], network: "udp", port: 443 },
          settings.mode === "per-app" ? { rule_set: ["apps-proxy"] } : { rule_set: ["apps-direct", "apps-other"], invert: true }
        ],
        action: "reject",
        no_drop: true
      }
    ] : [],
    // Other devices come from the local network only, and reach the internet, not this computer or its network.
    ...o.lanListen ? [
      { type: "logical", mode: "and", rules: [{ inbound: ["lan-in"] }, { source_ip_is_private: true, invert: true }], action: "reject" },
      { inbound: ["lan-in"], ip_is_private: true, action: "reject" },
      { inbound: ["lan-in"], domain: ["localhost"], domain_suffix: [".localhost", ".local", ".lan"], action: "reject" }
    ] : [],
    { action: "sniff" },
    ...o.dnsProcess ? [{ process_path_regex: [processPathRegex(o.dnsProcess)], outbound: "direct" }] : [],
    { protocol: "dns", action: "hijack-dns" },
    ...o.dnsListen ? [{ inbound: ["dns-in"], action: "hijack-dns" }] : [],
    ...o.redirect ? [{ inbound: ["block-in"], action: "reject" }] : [],
    ...o.probePort ? [{ inbound: ["probe-in"], outbound: "proxy" }] : [],
    ...useTun ? [{ inbound: ["tun-in"], source_port_range: [`${SPEED_TEST_PORTS.first}:${SPEED_TEST_PORTS.last}`], outbound: "proxy" }] : [],
    { ip_is_private: true, outbound: "direct" }
  ];
  if (o.bypassProcesses?.length) routeRules.push({ process_path_regex: o.bypassProcesses.map(processPathRegex), outbound: "direct" });
  routeRules.push({ rule_set: ["apps-block"], action: "reject" });
  if (o.redirect) routeRules.push({ inbound: [SITES_INBOUND], outbound: "proxy" });
  else if (settings.mode === "per-app") routeRules.push({ rule_set: ["sites-proxy"], outbound: "proxy" });
  routeRules.push({ rule_set: ["apps-direct"], outbound: "direct" });
  routeRules.push({ rule_set: ["apps-other"], outbound: "direct-other" });
  if (settings.bypassIran) {
    routeRules.push({ domain_suffix: [".ir"], outbound: "direct" });
    if (iranRules) routeRules.push({ rule_set: ["geosite-ir", "geoip-ir"], outbound: "direct" });
  }
  if (o.redirect) routeRules.push({ inbound: o.redirect.ports.map((_, i) => appsInbound(i)), outbound: "proxy" });
  if (settings.mode === "per-app") {
    routeRules.push({ rule_set: ["apps-proxy"], outbound: "proxy" });
    routeRules.push({ inbound: o.lanListen ? ["mixed-in", "lan-in"] : ["mixed-in"], outbound: "proxy" });
  }
  const ruleSets = APP_ACTIONS.map((action) => ({
    type: "local",
    tag: `apps-${action}`,
    format: "source",
    path: appRuleSetPath(o.appRulesDir, action)
  }));
  ruleSets.push({ type: "local", tag: "sites-proxy", format: "source", path: (0, import_node_path.join)(o.appRulesDir, "sites-proxy.json") });
  if (iranRules) {
    ruleSets.push(
      { type: "local", tag: "geoip-ir", format: "binary", path: (0, import_node_path.join)(o.rulesDir, "geoip-ir.srs") },
      { type: "local", tag: "geosite-ir", format: "binary", path: (0, import_node_path.join)(o.rulesDir, "geosite-ir.srs") }
    );
  }
  const route = {
    rules: routeRules,
    rule_set: ruleSets,
    final: settings.mode === "per-app" ? "direct" : "proxy",
    default_domain_resolver: "dns-local",
    find_process: true
  };
  if (o.defaultInterface) route.default_interface = o.defaultInterface;
  else route.auto_detect_interface = true;
  const experimental = {
    clash_api: { external_controller: `127.0.0.1:${o.clashApi.port}`, secret: o.clashApi.secret, default_mode: NORMAL_MODE }
  };
  if (o.cacheFile) experimental.cache_file = { enabled: true, path: o.cacheFile, store_fakeip: useTun && settings.dnsMode === "fakeip" || !!(o.redirect && o.dnsListen) };
  return {
    log: { level: settings.logLevel, timestamp: true },
    dns: buildDns(o, useTun, !!iranRules),
    inbounds,
    outbounds: [
      ...serverOutbounds(o.server, o.alternates, o.throughPort),
      { type: "direct", tag: "direct" },
      // Apps set to "Other VPN" leave through the other tool's adapter, so that tool
      // (e.g. EZConnect) carries them; without one they simply go direct.
      o.otherInterface ? { type: "direct", tag: "direct-other", bind_interface: o.otherInterface } : { type: "direct", tag: "direct-other" }
    ],
    route,
    experimental
  };
}
var THROUGH_TAG = "through";
function serverOutbounds(server, alternates = [], throughPort) {
  const others = alternates.filter((s) => s.id !== server.id);
  const via = (s) => throughPort && s.engine !== "xray" ? { detour: THROUGH_TAG } : {};
  const through = throughPort ? [{ type: "socks", tag: THROUGH_TAG, server: "127.0.0.1", server_port: throughPort, version: "5" }] : [];
  if (!others.length) return [{ ...normalizeOutbound(server.outbound), tag: "proxy", ...via(server) }, ...through];
  const members = [server, ...others];
  return [
    { type: "selector", tag: "proxy", outbounds: members.map((s) => serverTag(s.id)), default: serverTag(server.id), interrupt_exist_connections: true },
    ...members.map((s) => ({ ...normalizeOutbound(s.outbound), tag: serverTag(s.id), ...via(s) })),
    ...through
  ];
}
function buildHelperConfig(server, port, clashApi, through) {
  return {
    log: { level: "warn", timestamp: true },
    dns: { servers: [{ type: "local", tag: "dns-local" }] },
    inbounds: [{ type: "socks", tag: "helper-in", listen: "127.0.0.1", listen_port: port }],
    // `through`: the local SOCKS port of another tunnel that carries this one.
    outbounds: [
      { ...normalizeOutbound(server.outbound), tag: "proxy", ...through ? { detour: "outer" } : {} },
      ...through ? [{ type: "socks", tag: "outer", server: "127.0.0.1", server_port: through, version: "5" }] : []
    ],
    route: { final: "proxy", default_domain_resolver: "dns-local", auto_detect_interface: true },
    experimental: { clash_api: { external_controller: `127.0.0.1:${clashApi.port}`, secret: clashApi.secret } }
  };
}
function buildTestConfig(servers, clashApi) {
  return {
    log: { level: "warn", timestamp: true },
    dns: { servers: [{ type: "local", tag: "dns-local" }] },
    outbounds: [
      { type: "direct", tag: "direct" },
      ...servers.map((s) => ({ ...normalizeOutbound(s.outbound), tag: s.id }))
    ],
    // auto_detect_interface keeps the test's traffic off the running VPN's TUN adapter.
    route: { final: "direct", default_domain_resolver: "dns-local", auto_detect_interface: true },
    experimental: {
      clash_api: { external_controller: `127.0.0.1:${clashApi.port}`, secret: clashApi.secret }
    }
  };
}

// src/main/lan.ts
var import_node_child_process = require("node:child_process");
var import_node_net = require("node:net");
var import_node_os = require("node:os");
var import_node_util = require("node:util");
var exec = (0, import_node_util.promisify)(import_node_child_process.execFile);
var RULE = "Bridge LAN sharing";
var isLanIpv4 = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
var VIRTUAL = /^bridge$|vethernet|virtualbox|vmware|wsl|docker|loopback/i;
function lanAddresses(not = [], interfaces = (0, import_node_os.networkInterfaces)()) {
  const found = Object.entries(interfaces).filter(([name]) => !VIRTUAL.test(name) && !not.includes(name)).flatMap(([, addresses]) => addresses ?? []).filter((a) => a.family === "IPv4" && !a.internal && isLanIpv4(a.address)).map((a) => a.address);
  return [...found.filter((a) => a.startsWith("192.168.")), ...found.filter((a) => !a.startsWith("192.168."))];
}
function portIsFree(port, address) {
  return new Promise((resolve) => {
    const srv = (0, import_node_net.createServer)();
    srv.once("error", () => resolve(false));
    srv.listen({ port, host: address, exclusive: true }, () => srv.close(() => resolve(true)));
  });
}
var netsh = (...args) => exec("netsh.exe", ["advfirewall", "firewall", ...args], { windowsHide: true });
async function allowLan(program) {
  await netsh("delete", "rule", "name=all", "dir=in", `program=${program}`).catch(() => void 0);
  return netsh("add", "rule", `name=${RULE}`, "dir=in", "action=allow", `program=${program}`, "remoteip=localsubnet", "enable=yes", "profile=any").then(
    () => true,
    () => false
  );
}

// src/main/perapp.ts
var import_node_child_process2 = require("node:child_process");
var import_node_dgram = require("node:dgram");
var import_node_net2 = require("node:net");
var import_node_fs2 = require("node:fs");
var import_node_readline = require("node:readline");
var import_node_util2 = require("node:util");
var exec2 = (0, import_node_util2.promisify)(import_node_child_process2.execFile);
var DRIVER = "NDISRD";
var FIREWALL_RULE = "Bridge Per-App";
var NRPT_COMMENT = "Bridge";
function powershell(script) {
  return exec2("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], { windowsHide: true });
}
async function serviceState(name) {
  try {
    const { stdout } = await exec2("sc.exe", ["query", name], { windowsHide: true });
    return stdout.match(/STATE\s*:\s*\d+\s+(\w+)/)?.[1] ?? "UNKNOWN";
  } catch {
    return void 0;
  }
}
async function perAppDriverReady(helper) {
  return (0, import_node_fs2.existsSync)(helper) && !!await serviceState(DRIVER);
}
async function perAppRouteProblem(helper) {
  try {
    await exec2(helper, ["-check-route"], { windowsHide: true, timeout: 5e3 });
    return void 0;
  } catch (e) {
    const { stdout, message } = e;
    return stdout?.trim() || message;
  }
}
function perAppName(path) {
  const cut = path.lastIndexOf("\\");
  const dirs = path.slice(0, cut + 1);
  const version = dirs.search(/\d+(?:\.\d+)+/);
  return version > 0 ? dirs.slice(0, version) : path;
}
function appSlots(rules, slots) {
  const seen = /* @__PURE__ */ new Set();
  const out = [];
  for (const r of rules) {
    if (!r.enabled || r.action !== "proxy") continue;
    const name = perAppName(r.path);
    if (seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    out.push({ slot: Math.min(out.length, slots - 1), path: r.path, name });
  }
  return out;
}
function buildPerAppConfig(o) {
  const blocked = [...new Set(o.rules.filter((r) => r.enabled && r.action === "block").map((r) => perAppName(r.path)))];
  const proxies = [{ apps: blocked, port: o.blockPort }, ...appSlots(o.rules, o.ports.length).map((a) => ({ apps: [a.name], port: o.ports[a.slot] }))];
  return {
    user: o.user,
    password: o.password,
    // Apps set to Direct or Other VPN need nothing: whatever no rule names keeps its own route.
    proxies: proxies.filter((p) => p.apps.length),
    exclude: [...new Set(o.exclude)],
    // Always on: which sites get fake addresses is up to Bridge's DNS, so the list can change while connected.
    sites: { range: SITE_FAKE_RANGE, port: o.sitesPort },
    ...o.noQuic ? { noQuic: true } : {}
  };
}
async function allowThroughFirewall(helper, log) {
  try {
    const { stdout } = await exec2("netsh.exe", ["advfirewall", "firewall", "show", "rule", `name=${FIREWALL_RULE}`, "verbose"], { windowsHide: true });
    if (stdout.toLowerCase().includes(helper.toLowerCase())) return;
  } catch {
  }
  await exec2("netsh.exe", ["advfirewall", "firewall", "delete", "rule", `name=${FIREWALL_RULE}`], { windowsHide: true }).catch(() => void 0);
  await exec2("netsh.exe", ["advfirewall", "firewall", "add", "rule", `name=${FIREWALL_RULE}`, "dir=in", "action=allow", `program=${helper}`, "enable=yes", "profile=any"], { windowsHide: true }).catch(
    (e) => log(`Could not let the Per-App helper through Windows Firewall: ${e instanceof Error ? e.message : e}`, "warn")
  );
}
async function startPerApp(helper, configFile, o, log) {
  await allowThroughFirewall(helper, log);
  (0, import_node_fs2.writeFileSync)(configFile, JSON.stringify(buildPerAppConfig(o), null, 2));
  const child = (0, import_node_child_process2.spawn)(helper, ["-config", configFile, "-parent", String(process.pid)], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  const tail = () => lines.length ? `:
${lines.slice(-5).join("\n")}` : "";
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`The Per-App driver did not start in time${tail()}`));
    }, 15e3);
    const onLine = (line) => {
      if (line === "ready") {
        clearTimeout(timer);
        resolve();
        return;
      }
      lines.push(line);
      log(`[per-app] ${line}`, /fail|can't|couldn't|not installed|error/i.test(line) ? "warn" : "info");
    };
    (0, import_node_readline.createInterface)({ input: child.stdout }).on("line", onLine);
    (0, import_node_readline.createInterface)({ input: child.stderr }).on("line", onLine);
    child.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`The Per-App driver stopped (code ${code})${tail()}`));
    });
  });
  child.stdin?.on("error", () => void 0);
  return {
    setQuic: (passes) => void child.stdin?.write(passes ? "quic on\n" : "quic off\n"),
    stop: () => new Promise((resolve) => {
      if (child.exitCode !== null) return resolve();
      const timer = setTimeout(() => {
        child.kill();
        resolve();
      }, 3e3);
      child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
      child.stdin?.end();
    })
  };
}
var DNS_ADDRESSES = ["127.0.0.1", "127.0.0.53", "127.53.53.53"];
function udpFree(address) {
  return new Promise((resolve) => {
    const socket = (0, import_node_dgram.createSocket)("udp4");
    socket.once("error", () => resolve(false));
    socket.bind(53, address, () => socket.close(() => resolve(true)));
  });
}
function tcpFree(address) {
  return new Promise((resolve) => {
    const server = (0, import_node_net2.createServer)();
    server.once("error", () => resolve(false));
    server.listen(53, address, () => server.close(() => resolve(true)));
  });
}
async function freeDnsAddress() {
  for (const address of DNS_ADDRESSES) if (await udpFree(address) && await tcpFree(address)) return address;
  return void 0;
}
async function dnsPortOwners() {
  const { stdout } = await powershell(
    `@(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue) + @(Get-NetTCPConnection -LocalPort 53 -State Listen -ErrorAction SilentlyContinue) | ForEach-Object { '{0} on {1}' -f (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName, $_.LocalAddress } | Sort-Object -Unique`
  );
  return stdout.trim().split(/\r?\n/).filter(Boolean).join(", ");
}
async function pointDnsHere(address, fallback) {
  const servers = [address, ...fallback.filter((ip) => (0, import_node_net2.isIPv4)(ip) && !ip.startsWith("127."))].map((ip) => `'${ip}'`).join(",");
  await powershell(
    `Get-DnsClientNrptRule | Where-Object Comment -eq '${NRPT_COMMENT}' | Remove-DnsClientNrptRule -Force; Add-DnsClientNrptRule -Namespace '.' -NameServers ${servers} -Comment '${NRPT_COMMENT}'; Clear-DnsClientCache`
  );
}
function startWatchdog(bridgePid) {
  const script = `try { (Get-Process -Id ${bridgePid} -ErrorAction Stop).WaitForExit() } catch {}; $r = @(Get-DnsClientNrptRule | Where-Object Comment -eq '${NRPT_COMMENT}'); if ($r.Count) { $r | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache }`;
  const child = (0, import_node_child_process2.spawn)("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], {
    windowsHide: true,
    detached: true,
    stdio: "ignore"
  });
  child.unref();
  return child;
}
async function restoreDns() {
  const { stdout } = await powershell(
    `$r = @(Get-DnsClientNrptRule | Where-Object Comment -eq '${NRPT_COMMENT}'); if ($r.Count) { $r | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache }; $r.Count`
  );
  return Number(stdout.trim()) > 0;
}

// src/main/core.ts
var import_node_net11 = require("node:net");
var import_node_os3 = require("node:os");

// src/main/dnsrelay.ts
var import_node_dgram2 = require("node:dgram");
var import_node_http2 = require("node:http2");
var import_node_net4 = require("node:net");
var import_node_tls2 = require("node:tls");

// src/main/speedtest.ts
var import_node_crypto3 = require("node:crypto");
var import_node_net3 = require("node:net");
var import_node_tls = require("node:tls");
var HOST = "speed.cloudflare.com";
var DIAL_TIMEOUT_MS = 15e3;
var FIRST_BYTE_MS = 2e4;
var DOWNLOAD = { streams: 4, durationMs: 6e3, warmupMs: 1500, maxBytes: 15e7 };
var UPLOAD = { streams: 2, durationMs: 4e3, warmupMs: 1e3, maxBytes: 3e7 };
var DOWN_REQUEST_BYTES = 5e7;
var UP_REQUEST_BYTES = 1e7;
var UP_CHUNK = (0, import_node_crypto3.randomBytes)(64 * 1024);
function opened(s) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => s.destroy(new Error("Connecting timed out")), DIAL_TIMEOUT_MS);
    s.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    s.once("connect", () => {
      clearTimeout(timer);
      s.removeAllListeners("error");
      s.on("error", () => void 0);
      resolve(s);
    });
  });
}
function readExactly(s, n) {
  return new Promise((resolve, reject) => {
    const tryRead = () => {
      const chunk = s.read(n);
      if (!chunk) return;
      s.off("readable", tryRead);
      s.off("error", reject);
      s.off("close", onClose);
      resolve(chunk);
    };
    const onClose = () => reject(new Error("The local SOCKS connection closed"));
    s.on("readable", tryRead);
    s.once("error", reject);
    s.once("close", onClose);
    tryRead();
  });
}
function socksDialer(port, host = HOST, targetPort = 443) {
  return async () => {
    const s = await opened((0, import_node_net3.connect)({ host: "127.0.0.1", port }));
    s.write(Buffer.from([5, 1, 0]));
    if ((await readExactly(s, 2))[1] !== 0) throw new Error("SOCKS refused");
    const name = Buffer.from(host);
    s.write(Buffer.concat([Buffer.from([5, 1, 0, 3, name.length]), name, Buffer.from([targetPort >> 8, targetPort & 255])]));
    const head = await readExactly(s, 4);
    if (head[1] !== 0) throw new Error(`The VPN server could not reach the test server (SOCKS ${head[1]})`);
    await readExactly(s, (head[3] === 1 ? 4 : head[3] === 4 ? 16 : (await readExactly(s, 1))[0]) + 2);
    return s;
  };
}
var nextPort = SPEED_TEST_PORTS.first + Math.floor(Math.random() * (SPEED_TEST_PORTS.last - SPEED_TEST_PORTS.first));
function adapterDialer(findAddress) {
  let address;
  return async () => {
    address ??= findAddress(HOST);
    const ip = await address;
    if (!ip) throw new Error("Could not find the test server's address");
    for (let tries = 0; ; tries++) {
      nextPort = nextPort >= SPEED_TEST_PORTS.last ? SPEED_TEST_PORTS.first : nextPort + 1;
      try {
        return await opened((0, import_node_net3.connect)({ host: ip, port: 443, localPort: nextPort, family: 4 }));
      } catch (e) {
        if (e.code !== "EADDRINUSE" || tries >= 20) throw e;
      }
    }
  };
}
function transfer(dial, upload, count, stopped, track) {
  return dial().then(
    (raw) => new Promise((resolve, reject) => {
      const s = (0, import_node_tls.connect)({ socket: raw, servername: HOST, ALPNProtocols: ["http/1.1"] });
      track(s);
      const request2 = upload ? `POST /__up HTTP/1.1\r
Host: ${HOST}\r
User-Agent: Bridge\r
Content-Type: application/octet-stream\r
Content-Length: ${UP_REQUEST_BYTES}\r
Connection: close\r
\r
` : `GET /__down?bytes=${DOWN_REQUEST_BYTES} HTTP/1.1\r
Host: ${HOST}\r
User-Agent: Bridge\r
Accept: */*\r
Connection: close\r
\r
`;
      let head = Buffer.alloc(0);
      const finish = (e) => {
        s.destroy();
        raw.destroy();
        if (e && !stopped()) reject(e);
        else resolve();
      };
      s.once("secureConnect", () => {
        s.write(request2);
        if (!upload) return;
        let left = UP_REQUEST_BYTES;
        const pump = () => {
          if (stopped() || left <= 0 || s.destroyed) return;
          const chunk = left >= UP_CHUNK.length ? UP_CHUNK : UP_CHUNK.subarray(0, left);
          left -= chunk.length;
          s.write(chunk, () => {
            count(chunk.length);
            pump();
          });
        };
        pump();
      });
      s.on("data", (d) => {
        if (!head) {
          if (!upload) count(d.length);
          return;
        }
        head = Buffer.concat([head, d]);
        const end = head.indexOf("\r\n\r\n");
        if (end < 0) return;
        const code = Number(head.subarray(0, end).toString().split(" ")[1]);
        if (code < 200 || code >= 300) return finish(new Error(`The test server answered HTTP ${code}`));
        if (!upload) count(head.length - end - 4);
        head = void 0;
      });
      s.once("error", finish);
      s.once("close", () => finish());
    })
  );
}
function averageMbps(samples, warmupMs) {
  const last = samples.at(-1);
  if (!last) return 0;
  const first = samples[0];
  const start = samples.find((s) => s.at - first.at >= warmupMs && s !== last) ?? first;
  const ms = last.at - start.at;
  return ms > 0 ? (last.bytes - start.bytes) * 8 / ms / 1e3 : 0;
}
async function measure(dial, upload, m, hooks = {}) {
  let bytes = 0;
  let firstAt = 0;
  let stop = false;
  let workerError;
  let problem;
  const sockets = /* @__PURE__ */ new Set();
  const samples = [];
  const halt = () => {
    stop = true;
    for (const s of sockets) s.destroy();
  };
  hooks.signal?.addEventListener("abort", halt);
  const count = (n) => {
    if (n <= 0) return;
    bytes += n;
    if (firstAt) return;
    firstAt = performance.now();
    samples.push({ at: firstAt, bytes });
    if (hooks.verify) {
      setTimeout(() => {
        void hooks.verify?.().then((found) => {
          if (found && !stop) {
            problem = found;
            halt();
          }
        });
      }, 1e3);
    }
  };
  const startedAt = performance.now();
  let lastTick = { at: startedAt, bytes: 0 };
  const ticker = setInterval(() => {
    const at = performance.now();
    if (firstAt) samples.push({ at, bytes });
    if (at > lastTick.at) hooks.onMbps?.((bytes - lastTick.bytes) * 8 / (at - lastTick.at) / 1e3);
    lastTick = { at, bytes };
    const timedOut = firstAt ? at - firstAt >= m.durationMs : at - startedAt >= FIRST_BYTE_MS;
    if (timedOut || bytes >= m.maxBytes) halt();
  }, 250);
  const worker = async () => {
    let failures = 0;
    while (!stop) {
      const before = bytes;
      try {
        await transfer(dial, upload, count, () => stop, (s) => {
          sockets.add(s);
          s.once("close", () => sockets.delete(s));
          if (stop) s.destroy();
        });
      } catch (e) {
        workerError ??= e instanceof Error ? e : new Error(String(e));
        if (++failures >= 3) return;
        await new Promise((r) => setTimeout(r, 300));
      }
      if (bytes > before) failures = 0;
    }
  };
  await Promise.all(Array.from({ length: m.streams }, worker));
  clearInterval(ticker);
  hooks.signal?.removeEventListener("abort", halt);
  stop = true;
  if (firstAt) samples.push({ at: performance.now(), bytes });
  if (hooks.signal?.aborted) throw new Error("Stopped");
  if (problem) throw new Error(problem);
  if (!firstAt) throw workerError ?? new Error("The test server did not answer");
  return { mbps: averageMbps(samples, m.warmupMs), usedBytes: bytes };
}
var QUICK_DOWN_BYTES = 8e6;
var QUICK_UP_BYTES = 3e6;
var QUICK_DOWN_MS = 3e3;
var QUICK_UP_MS = 8e3;
var QUICK_WARMUP_MS = 500;
var QUICK_MIN_MEASURE_MS = 300;
var QUICK_SOURCES = [
  { host: HOST, path: `/__down?bytes=${QUICK_DOWN_BYTES}` },
  { host: "cachefly.cachefly.net", path: "/10mb.test" },
  { host: "proof.ovh.net", path: "/files/10Mb.dat" }
];
var trusted = /* @__PURE__ */ new Map();
function trustOn(port, ca) {
  if (ca) trusted.set(port, ca);
  else trusted.delete(port);
}
var trustFor = (port) => trusted.has(port) ? { ca: [...import_node_tls.rootCertificates, trusted.get(port)] } : {};
function quickSocket(port, host, start, onData, deadlineMs) {
  return socksDialer(port, host)().then(
    (raw) => new Promise((resolve) => {
      const s = (0, import_node_tls.connect)({ socket: raw, servername: host, ALPNProtocols: ["http/1.1"], ...trustFor(port) });
      const end = () => {
        clearTimeout(timer);
        s.destroy();
        raw.destroy();
        resolve();
      };
      const timer = setTimeout(end, deadlineMs);
      s.once("secureConnect", () => start(s));
      s.on("data", onData);
      s.once("error", end);
      s.once("close", end);
    })
  );
}
async function quickGet(port, host, path, deadlineMs = QUICK_DOWN_MS) {
  let head = Buffer.alloc(0);
  let refused = false;
  let bytes = 0;
  let firstAt = 0;
  let mark;
  let lastAt = 0;
  let askedAt = 0;
  await quickSocket(
    port,
    host,
    (s) => (askedAt = performance.now()) && s.write(`GET ${path} HTTP/1.1\r
Host: ${host}\r
User-Agent: Bridge\r
Accept: */*\r
Connection: close\r
\r
`),
    (d) => {
      let body = d.length;
      if (head) {
        head = Buffer.concat([head, d]);
        const end = head.indexOf("\r\n\r\n");
        if (end < 0) return;
        const code = Number(head.subarray(0, end).toString().split(" ")[1]);
        refused = code < 200 || code >= 300;
        body = head.length - end - 4;
        head = void 0;
      }
      if (refused) return;
      lastAt = performance.now();
      firstAt ||= lastAt;
      bytes += body;
      if (!mark && lastAt - firstAt >= QUICK_WARMUP_MS) mark = { at: lastAt, bytes };
    },
    deadlineMs
  );
  if (refused || !bytes || lastAt <= firstAt) return void 0;
  const enoughAfter = mark && lastAt - mark.at >= QUICK_MIN_MEASURE_MS && bytes - mark.bytes >= bytes / 4;
  const from = mark && enoughAfter ? mark : { at: lastAt - firstAt >= QUICK_MIN_MEASURE_MS ? firstAt : askedAt, bytes: 0 };
  return (bytes - from.bytes) * 8 / (lastAt - from.at) / 1e3;
}
async function quickPost(port, bytes = QUICK_UP_BYTES, deadlineMs = QUICK_UP_MS) {
  let startAt = 0;
  let doneAt = 0;
  await quickSocket(
    port,
    HOST,
    (s) => {
      s.write(`POST /__up HTTP/1.1\r
Host: ${HOST}\r
User-Agent: Bridge\r
Content-Type: application/octet-stream\r
Content-Length: ${bytes}\r
Connection: close\r
\r
`);
      startAt = performance.now();
      let left = bytes;
      const pump = () => {
        while (left > 0 && !s.destroyed) {
          const chunk = left >= UP_CHUNK.length ? UP_CHUNK : UP_CHUNK.subarray(0, left);
          left -= chunk.length;
          if (!s.write(chunk)) return void s.once("drain", pump);
        }
      };
      pump();
    },
    (d) => {
      if (!doneAt && /^HTTP\/1\.1 2/.test(d.toString("latin1", 0, 12))) doneAt = performance.now();
    },
    deadlineMs
  );
  if (doneAt > startAt) return bytes * 8 / (doneAt - startAt) / 1e3;
  return startAt && performance.now() - startAt > deadlineMs / 2 ? 0 : void 0;
}
async function quickSpeed(port) {
  let down;
  for (const { host, path } of QUICK_SOURCES) {
    down = await quickGet(port, host, path).catch(() => void 0);
    if (down) break;
  }
  const up = await quickPost(port).catch(() => void 0);
  return { downMbps: down && Math.round(down), upMbps: up ? Math.round(up) : void 0 };
}
function directPing(deadlineMs = 8e3) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const s = (0, import_node_tls.connect)({ host: "www.google.com", port: 443, servername: "www.google.com", ALPNProtocols: ["http/1.1"] });
    const timer = setTimeout(() => s.destroy(new Error("timeout")), deadlineMs);
    s.once("secureConnect", () => s.write("GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nUser-Agent: Bridge\r\nConnection: close\r\n\r\n"));
    s.once("data", (d) => {
      clearTimeout(timer);
      s.destroy();
      if (/^HTTP\/1\.[01] 204/.test(d.toString("latin1", 0, 12))) resolve(Math.round(performance.now() - t0));
      else reject(new Error("unexpected answer"));
    });
    s.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}
function tcpPing(host, port, deadlineMs = 5e3, localAddress) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const s = (0, import_node_net3.connect)({ host, port, localAddress });
    const timer = setTimeout(() => s.destroy(new Error("timeout")), deadlineMs);
    s.once("connect", () => {
      clearTimeout(timer);
      s.destroy();
      resolve(Math.round(performance.now() - t0));
    });
    s.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}
function tlsScreen(host, port, servername, deadlineMs = 5e3, localAddress, anyCert = false) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const via = localAddress ? { socket: (0, import_node_net3.connect)({ host, port, localAddress }) } : { host, port };
    const s = (0, import_node_tls.connect)({ ...via, servername, ALPNProtocols: ["h2", "http/1.1"], rejectUnauthorized: false });
    const done = (ms) => {
      clearTimeout(timer);
      s.destroy();
      resolve(ms);
    };
    const timer = setTimeout(() => done(), deadlineMs);
    s.once("secureConnect", () => {
      const cert = s.getPeerCertificate();
      done(anyCert || cert && (0, import_node_tls.checkServerIdentity)(servername, cert) === void 0 ? Math.round(performance.now() - t0) : void 0);
    });
    s.once("error", () => done());
  });
}
var SMALL_PAGES = { google: { host: "www.google.com", path: "/generate_204" }, cloudflare: { host: "www.cloudflare.com", path: "/cdn-cgi/trace" } };
async function quickPing(port, deadlineMs = 6e3, from = "google") {
  const { host, path } = SMALL_PAGES[from];
  const t0 = performance.now();
  let ok = false;
  await withDeadline(
    quickSocket(
      port,
      host,
      (s) => s.write(`GET ${path} HTTP/1.1\r
Host: ${host}\r
User-Agent: Bridge\r
Connection: close\r
\r
`),
      (d) => {
        if (/^HTTP\/1\.[01] 20[04]/.test(d.toString("latin1", 0, 12))) ok = true;
      },
      deadlineMs
    ),
    deadlineMs + 2e3
  ).catch(() => void 0);
  return ok ? Math.round(performance.now() - t0) : void 0;
}
async function answers(port, ms, halt = () => false) {
  const until = Date.now() + ms;
  let ok = false;
  let open2 = 0;
  for (let next = 0; Date.now() < until && !ok && !halt(); await new Promise((r) => setTimeout(r, 50))) {
    if (Date.now() < next || open2 && until - Date.now() < 1500) continue;
    next = Date.now() + ANSWERS_AGAIN_MS;
    for (const from of ["google", "cloudflare"]) {
      open2++;
      void quickPing(port, until - Date.now(), from).then((t) => {
        open2--;
        ok ||= t !== void 0;
        if (t === void 0 && !open2) next = Math.min(next, Date.now() + 500);
      });
    }
  }
  return ok;
}
var ANSWERS_AGAIN_MS = 3e3;
async function provesItself(port, ms, halt = () => false) {
  const load = quickGet(port, QUICK_SOURCES[0].host, `/__down?bytes=${PROOF_BYTES}`, 2500).catch(() => void 0);
  if (!await answers(port, ms, halt) || halt()) return false;
  await withDeadline(load, 3e3).catch(() => void 0);
  return !halt() && answers(port, 6e3, halt);
}
var PROOF_BYTES = 2e5;
async function quickDown(port, bytes, deadlineMs) {
  const from = (host, path, ms) => withDeadline(quickGet(port, host, path, ms), ms + 5e3).catch(() => void 0);
  const down = await from(HOST, `/__down?bytes=${bytes}`, deadlineMs) ?? await from(QUICK_SOURCES[1].host, QUICK_SOURCES[1].path, Math.min(deadlineMs, 1500));
  return down && Math.round(down * 10) / 10;
}
async function quickUp(port, bytes = QUICK_UP_BYTES, deadlineMs = QUICK_UP_MS) {
  const up = await withDeadline(quickPost(port, bytes, deadlineMs), deadlineMs + 3e3).catch(() => void 0);
  return up && Math.round(up * 10) / 10;
}
async function quickExit(port) {
  const ask = async (host, path, read) => {
    let text = "";
    await quickSocket(port, host, (s) => s.write(`GET ${path} HTTP/1.1\r
Host: ${host}\r
User-Agent: Bridge\r
Accept: */*\r
Connection: close\r
\r
`), (d) => text += d.toString("latin1"), 6e3);
    const code = read(text);
    return code && /^[A-Za-z]{2}$/.test(code) && code.toUpperCase() !== "XX" ? code.toUpperCase() : void 0;
  };
  const trace = () => ask("www.cloudflare.com", "/cdn-cgi/trace", (b) => b.match(/^loc=(\w+)/m)?.[1]);
  const country = () => ask("api.country.is", "/", (b) => b.match(/"country"\s*:\s*"(\w+)"/)?.[1]);
  const who = () => ask("ipwho.is", "/", (b) => b.match(/"country_code"\s*:\s*"(\w+)"/)?.[1]);
  return await withDeadline(trace()).catch(() => void 0) ?? await withDeadline(country()).catch(() => void 0) ?? await withDeadline(who()).catch(() => void 0);
}
function withDeadline(p, ms = 8e3) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout")), ms);
    p.then(resolve, reject).finally(() => clearTimeout(timer));
  });
}
async function runPath(dial, onProgress, verify, signal) {
  const result = { usedBytes: 0 };
  try {
    const down = await measure(dial, false, DOWNLOAD, { onMbps: (v) => onProgress("download", v), verify, signal });
    result.downMbps = down.mbps;
    result.usedBytes += down.usedBytes;
  } catch (e) {
    if (signal?.aborted) throw e;
    result.error = e instanceof Error ? e.message : String(e);
    return result;
  }
  try {
    const up = await measure(dial, true, UPLOAD, { onMbps: (v) => onProgress("upload", v), signal });
    result.upMbps = up.mbps;
    result.usedBytes += up.usedBytes;
  } catch (e) {
    if (signal?.aborted) throw e;
    result.error = e instanceof Error ? e.message : String(e);
  }
  return result;
}

// src/main/dnsrelay.ts
var HEDGE_MS = [0, 300, 800];
var VIA_VPN_MS = 1500;
var PLAIN_AFTER_VPN_MS = 2e3;
var ATTEMPT_MS = 2500;
var ANSWER_MS = 6e3;
var PENALTY_MS = 2e4;
var REPORT_EVERY_MS = 6e4;
var HEADER_BYTES = 12;
var SERVFAIL = 2;
var UNREACHABLE_MS = 5 * 6e4;
var MAX_REMEMBERED = 2e4;
var OTHER_ANSWER_MS = 800;
var TYPE_A = 1;
function skipName(msg, at) {
  for (; ; ) {
    const size = msg[at];
    if (size === void 0) throw new RangeError("Name past the end");
    if (size === 0) return at + 1;
    if ((size & 192) === 192) return at + 2;
    at += size + 1;
  }
}
function answerAddresses(msg) {
  const found = [];
  try {
    const questions = msg.readUInt16BE(4);
    const answers2 = msg.readUInt16BE(6);
    let at = HEADER_BYTES;
    for (let i = 0; i < questions; i++) at = skipName(msg, at) + 4;
    for (let i = 0; i < answers2; i++) {
      at = skipName(msg, at);
      const type = msg.readUInt16BE(at);
      const size = msg.readUInt16BE(at + 8);
      at += 10;
      if (at + size > msg.length) throw new RangeError("Record past the end");
      if (type === TYPE_A && size === 4) found.push({ ip: `${msg[at]}.${msg[at + 1]}.${msg[at + 2]}.${msg[at + 3]}`, offset: at });
      at += size;
    }
  } catch {
    return [];
  }
  return found;
}
function isBlockPage(ip) {
  return ip.startsWith("10.10.34.");
}
var PlainClient = class {
  constructor(name, server, localAddress) {
    this.name = name;
    this.server = server;
    this.localAddress = localAddress;
  }
  stalledUntil = 0;
  ask(query) {
    return new Promise((resolve, reject) => {
      const socket = (0, import_node_dgram2.createSocket)("udp4");
      const id = Math.floor(Math.random() * 65536);
      const wire = Buffer.from(query);
      wire.writeUInt16BE(id, 0);
      let settled = false;
      const done = (e, answer) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          socket.close();
        } catch {
        }
        if (e) reject(e);
        else resolve(answer);
      };
      const timer = setTimeout(() => done(new Error("No answer")), ATTEMPT_MS);
      socket.on("error", (e) => done(e));
      socket.on("message", (msg) => {
        if (msg.length < HEADER_BYTES || msg.readUInt16BE(0) !== id) return;
        if (msg[2] & 2) return done(new Error("Answer too long for plain DNS"));
        if (answerAddresses(msg).some((a) => isBlockPage(a.ip))) return done(new Error("Censored answer (10.10.34.x)"));
        const answer = Buffer.from(msg);
        answer.writeUInt16BE(0, 0);
        done(void 0, answer);
      });
      const [host, port] = this.server.split(":");
      socket.bind({ port: 0, address: this.localAddress }, () => socket.send(wire, Number(port ?? 53), host));
    });
  }
  reset() {
  }
  close() {
  }
};
var DohClient = class {
  constructor(name, open2) {
    this.name = name;
    this.open = open2;
  }
  session;
  stalledUntil = 0;
  connect() {
    if (this.session) return this.session;
    const opening = this.open().then((s) => {
      const forget = () => {
        if (this.session === opening) this.session = void 0;
      };
      s.once("close", forget);
      s.once("goaway", forget);
      s.once("error", forget);
      return s;
    });
    opening.catch(() => {
      if (this.session === opening) this.session = void 0;
    });
    return this.session = opening;
  }
  /** Drops the connection, so the next question opens a new one instead of waiting on this one. */
  reset() {
    const old = this.session;
    this.session = void 0;
    void old?.then(
      (s) => s.destroy(),
      () => void 0
    );
  }
  async ask(query) {
    const session = await this.connect();
    return new Promise((resolve, reject) => {
      const req = session.request({ [import_node_http2.constants.HTTP2_HEADER_METHOD]: "POST", [import_node_http2.constants.HTTP2_HEADER_PATH]: "/dns-query", [import_node_http2.constants.HTTP2_HEADER_CONTENT_TYPE]: "application/dns-message", [import_node_http2.constants.HTTP2_HEADER_ACCEPT]: "application/dns-message", [import_node_http2.constants.HTTP2_HEADER_CONTENT_LENGTH]: query.length });
      const chunks = [];
      req.on("response", (headers) => {
        if (Number(headers[import_node_http2.constants.HTTP2_HEADER_STATUS]) !== 200) reject(new Error(`HTTP ${headers[import_node_http2.constants.HTTP2_HEADER_STATUS]}`));
      });
      req.on("data", (d) => chunks.push(d));
      req.once("error", reject);
      req.once("close", () => {
        const body = Buffer.concat(chunks);
        if (body.length >= HEADER_BYTES) resolve(body);
        else reject(new Error("Empty answer"));
      });
      req.end(query);
    });
  }
  close() {
    this.reset();
  }
};
function tlsSession(authority, options) {
  return new Promise((resolve, reject) => {
    const tls = (0, import_node_tls2.connect)({ ...options, ALPNProtocols: ["h2"] });
    const session = (0, import_node_http2.connect)(authority, { createConnection: () => tls });
    const fail = (e) => {
      session.destroy();
      tls.destroy();
      reject(e);
    };
    const timer = setTimeout(() => fail(new Error("Connecting timed out")), ATTEMPT_MS);
    session.once("error", fail);
    session.once("connect", () => {
      clearTimeout(timer);
      session.off("error", fail);
      session.on("error", () => void 0);
      resolve(session);
    });
  });
}
var DnsRelay = class {
  constructor(o) {
    this.o = o;
    this.direct = o.servers.map((s) => {
      const port = s.port ?? 443;
      return new DohClient(s.host, () => tlsSession(`https://${s.servername ?? s.host}`, { host: s.host, port, servername: s.servername, localAddress: o.localAddress }));
    });
    const last = o.vpnServer ?? o.servers[0];
    if (o.proxyPort && last) {
      this.viaVpn = new DohClient("the VPN", async () => {
        const port = o.proxyPort?.();
        if (!port) throw new Error("Not connected yet");
        const raw = await socksDialer(port, last.host, last.port ?? 443)();
        return tlsSession(`https://${last.servername ?? last.host}`, { socket: raw, host: last.host, servername: last.servername });
      });
    }
    if (o.directDown) for (const c of this.direct) c.stalledUntil = Date.now() + PENALTY_MS;
    if (o.plainDns) this.plain = new PlainClient(`your network's DNS ${o.plainDns}`, o.plainDns, o.localAddress);
  }
  server;
  direct;
  viaVpn;
  plain;
  questions = /* @__PURE__ */ new Map();
  sockets = /* @__PURE__ */ new Set();
  watchdogs = /* @__PURE__ */ new Set();
  stats = { answered: 0, backup: 0, viaVpn: 0, plain: 0, failed: 0, slowest: 0, replaced: 0 };
  /** Addresses Direct traffic timed out on, until when they are avoided. */
  unreachable = /* @__PURE__ */ new Map();
  /** Addresses DNS has given out. */
  seen = /* @__PURE__ */ new Set();
  reportTimer;
  /** For tests and logs: how many questions went out, after joining identical ones. */
  upstreamAsked = 0;
  lastError;
  /** Starts listening on a free local port and returns it. */
  start() {
    return new Promise((resolve, reject) => {
      const server = (0, import_node_net4.createServer)((s) => this.serve(s));
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        this.server = server;
        this.reportTimer = setInterval(() => this.report(), REPORT_EVERY_MS);
        this.reportTimer.unref();
        resolve(server.address().port);
      });
    });
  }
  stop() {
    clearInterval(this.reportTimer);
    this.server?.close();
    this.server = void 0;
    for (const s of this.sockets) s.destroy();
    for (const q of this.questions.values()) for (const t of q.timers) clearTimeout(t);
    for (const t of this.watchdogs) clearTimeout(t);
    this.questions.clear();
    for (const c of [...this.direct, this.viaVpn, this.plain]) c?.close();
  }
  /** DNS over TCP: each message starts with its 2-byte length. */
  serve(socket) {
    this.sockets.add(socket);
    let buffer = Buffer.alloc(0);
    socket.on("data", (d) => {
      buffer = Buffer.concat([buffer, d]);
      while (buffer.length >= 2 && buffer.length >= 2 + buffer.readUInt16BE(0)) {
        const size = buffer.readUInt16BE(0);
        this.onQuery(buffer.subarray(2, 2 + size), socket);
        buffer = buffer.subarray(2 + size);
      }
    });
    socket.on("error", () => void 0);
    socket.once("close", () => this.sockets.delete(socket));
  }
  onQuery(query, socket) {
    if (query.length < HEADER_BYTES) return;
    const id = query.readUInt16BE(0);
    const key = query.subarray(2).toString("latin1");
    const asked = this.questions.get(key);
    if (asked) return void asked.waiters.push({ socket, id });
    const question2 = { waiters: [{ socket, id }], timers: [], done: false };
    this.questions.set(key, question2);
    const wire = Buffer.from(query);
    wire.writeUInt16BE(0, 0);
    this.resolve(key, question2, wire);
  }
  resolve(key, question2, wire) {
    const t0 = performance.now();
    const now = Date.now();
    const line = [...this.direct].sort((a, b) => Number(a.stalledUntil > now) - Number(b.stalledUntil > now));
    let failures = 0;
    const vpn = this.viaVpn;
    const plain = this.plain;
    const attempts = Math.min(line.length, HEDGE_MS.length) + (vpn ? 1 : 0) + (plain ? 1 : 0);
    const asked = /* @__PURE__ */ new Set();
    let pending = 0;
    let held;
    const finish = (answer, client) => {
      if (question2.done) return;
      question2.done = true;
      this.questions.delete(key);
      for (const t of question2.timers) clearTimeout(t);
      const ms = performance.now() - t0;
      this.stats.slowest = Math.max(this.stats.slowest, ms);
      if (!answer) this.stats.failed++;
      else {
        this.stats.answered++;
        if (client === vpn) this.stats.viaVpn++;
        else if (client === plain) this.stats.plain++;
        else if (client !== line[0]) this.stats.backup++;
      }
      for (const w of question2.waiters) this.reply(w, answer, wire);
    };
    const ask = (client) => {
      if (question2.done || asked.has(client)) return;
      this.upstreamAsked++;
      const watchdog = setTimeout(() => {
        client.stalledUntil = Date.now() + PENALTY_MS;
        client.reset();
      }, ATTEMPT_MS);
      this.watchdogs.add(watchdog);
      const settled = () => {
        clearTimeout(watchdog);
        this.watchdogs.delete(watchdog);
      };
      asked.add(client);
      pending++;
      client.ask(wire).then(
        (answer) => {
          settled();
          pending--;
          client.stalledUntil = 0;
          if (question2.done) return;
          const usable = this.avoidUnreachable(answer);
          if (usable) return finish(usable, client);
          if (!held) {
            held = { answer, client };
            question2.timers.push(setTimeout(() => finish(answer, client), OTHER_ANSWER_MS));
            for (const other of line) if (!asked.has(other)) ask(other);
          }
          if (!pending) finish(held.answer, held.client);
        },
        (e) => {
          settled();
          pending--;
          this.lastError = `${client.name}: ${e instanceof Error ? e.message : e}`;
          if (client !== vpn && client !== plain) client.stalledUntil = Date.now() + PENALTY_MS;
          if (held && !pending) return finish(held.answer, held.client);
          if (++failures >= attempts) return finish(void 0);
          if (vpn && !asked.has(vpn) && line.every((c) => c.stalledUntil > Date.now())) ask(vpn);
          else if (plain && vpn && asked.has(vpn) && !pending) ask(plain);
        }
      );
    };
    line.slice(0, HEDGE_MS.length).forEach((client, i) => {
      if (HEDGE_MS[i] === 0) ask(client);
      else question2.timers.push(setTimeout(() => ask(client), HEDGE_MS[i]));
    });
    const vpnAt = vpn ? line.every((c) => c.stalledUntil > now) ? 0 : VIA_VPN_MS : HEDGE_MS[HEDGE_MS.length - 1];
    if (vpn) question2.timers.push(setTimeout(() => ask(vpn), vpnAt));
    if (plain) question2.timers.push(setTimeout(() => ask(plain), vpnAt + PLAIN_AFTER_VPN_MS));
    question2.timers.push(setTimeout(() => finish(void 0), ANSWER_MS));
  }
  /**
   * Bridge's log says this address timed out on the direct network. Answers stop offering it for a
   * while. Returns whether DNS gave it out, so looking it up again can lead somewhere else; an
   * address an app dialled by itself isn't helped by that.
   * Only addresses that Direct traffic already failed on count: testing every answer ahead of
   * time would show the ISP which blocked sites the apps on the VPN are looking up.
   */
  markUnreachable(ip) {
    this.unreachable.set(ip, Date.now() + UNREACHABLE_MS);
    if (this.unreachable.size > MAX_REMEMBERED) this.unreachable.delete(this.unreachable.keys().next().value);
    return this.seen.has(ip);
  }
  isUnreachable(ip) {
    const until = this.unreachable.get(ip);
    if (until === void 0) return false;
    if (until > Date.now()) return true;
    this.unreachable.delete(ip);
    return false;
  }
  /**
   * The answer with addresses known to time out replaced by a working one from the same answer, or
   * undefined when it has nothing else to offer. They are overwritten rather than removed because
   * other records in the message may point at the bytes around them. Without this, an app sticks
   * to the bad address: the VPN adapter accepts every connection right away, so the app never sees
   * the failure that would make it try the next address.
   */
  avoidUnreachable(answer) {
    const addresses = answerAddresses(answer);
    if (this.seen.size > MAX_REMEMBERED) this.seen.clear();
    for (const a of addresses) this.seen.add(a.ip);
    const bad = addresses.filter((a) => this.isUnreachable(a.ip));
    if (!bad.length) return answer;
    const good = addresses.find((a) => !this.isUnreachable(a.ip));
    if (!good) return void 0;
    const fixed = Buffer.from(answer);
    for (const a of bad) answer.copy(fixed, a.offset, good.offset, good.offset + 4);
    this.stats.replaced += bad.length;
    return fixed;
  }
  reply(w, answer, query) {
    if (w.socket.destroyed) return;
    const body = Buffer.from(answer ?? query);
    body.writeUInt16BE(w.id, 0);
    if (!answer) body.writeUInt16BE(33152 | SERVFAIL, 2);
    const size = Buffer.alloc(2);
    size.writeUInt16BE(body.length, 0);
    w.socket.write(Buffer.concat([size, body]));
  }
  /** One line a minute, only when lookups had trouble, so the logs say what the network is doing. */
  report() {
    const s = this.stats;
    this.stats = { answered: 0, backup: 0, viaVpn: 0, plain: 0, failed: 0, slowest: 0, replaced: 0 };
    if (!s.backup && !s.viaVpn && !s.plain && !s.failed && !s.replaced) return;
    this.o.log?.(`DNS: in the last minute ${s.answered} answered, ${s.backup} by a backup server, ${s.viaVpn} through the VPN because the direct network didn't answer, ${s.plain ? `${s.plain} by your network's own DNS because the VPN didn't answer either, ` : ""}${s.failed} not answered, ${s.replaced} addresses that time out replaced; slowest ${Math.round(s.slowest)} ms${this.lastError ? ` (last problem: ${this.lastError})` : ""}`, s.failed || s.viaVpn ? "warn" : "info");
    this.lastError = void 0;
  }
};

// src/main/resolve.ts
var import_node_dns = require("node:dns");
var import_node_fs3 = require("node:fs");
var import_node_net5 = require("node:net");
function isBogusAddress(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return true;
  const [a, b] = p;
  return a === 0 || a === 10 || // includes Iran's DNS-poisoning answers 10.10.34.x
  a === 127 || a === 100 && b >= 64 && b <= 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 || a === 198 && (b === 18 || b === 19) || a >= 224;
}
async function viaDoh(url, name) {
  const res = await fetch(url, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(4e3) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const body = await res.json();
  const ip = body.Answer?.find((a) => a.type === 1 && !isBogusAddress(a.data))?.data;
  if (!ip) throw new Error(`no usable A record for ${name}`);
  return ip;
}
async function viaSystem(name) {
  const { address } = await import_node_dns.promises.lookup(name, { family: 4 });
  if (isBogusAddress(address)) throw new Error(`poisoned answer ${address}`);
  return address;
}
async function dnsServerWorks(server) {
  const resolver = new import_node_dns.Resolver({ timeout: 2e3, tries: 1 });
  resolver.setServers([server]);
  return new Promise((resolve) => {
    resolver.resolve4("www.microsoft.com", (err, addresses) => resolve(!err && addresses.some((a) => !isBogusAddress(a))));
  });
}
function dnsQueryPacket(name) {
  const header = Buffer.from([0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
  const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  return Buffer.concat([header, ...labels, Buffer.from([0, 0, 1, 0, 1])]);
}
async function dohServerWorks(server) {
  try {
    const q = dnsQueryPacket("www.microsoft.com").toString("base64url");
    const res = await fetch(`https://${server}/dns-query?dns=${q}`, {
      headers: { accept: "application/dns-message" },
      signal: AbortSignal.timeout(3e3)
    });
    if (!res.ok) return false;
    const body = Buffer.from(await res.arrayBuffer());
    return body.length > 12 && body.readUInt16BE(6) > 0;
  } catch {
    return false;
  }
}
var DOH_SERVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1", "8.8.4.4", "149.112.112.112"];
var DOH_GRACE_MS = 600;
async function answering(servers, works, graceMs = DOH_GRACE_MS) {
  const ok = /* @__PURE__ */ new Set();
  await new Promise((done) => {
    let left = servers.length;
    for (const s of servers)
      void works(s).then((yes) => {
        if (yes && ok.size === 0) setTimeout(done, graceMs);
        if (yes) ok.add(s);
        if (--left === 0) done();
      });
  });
  return servers.filter((s) => ok.has(s));
}
async function pickDirectDns(networkServers, log) {
  const working = await answering(DOH_SERVERS, dohServerWorks);
  if (working.length) return { type: "https", server: working[0], working };
  log("No DNS-over-HTTPS server answered directly; looking for plain DNS as a last resort", "warn");
  const usable = networkServers.filter((s) => !s.startsWith("127.") && !s.startsWith("0."));
  for (const s of networkServers.filter((s2) => !usable.includes(s2))) log(`Network DNS ${s} is a local address (probably another VPN tool), not using it`, "warn");
  const candidates = [.../* @__PURE__ */ new Set([...usable, "1.1.1.1", "8.8.8.8"])];
  const results = await Promise.all(candidates.map((s) => dnsServerWorks(s)));
  const udp = candidates.find((_, i) => results[i]);
  return udp ? { type: "udp", server: udp } : void 0;
}
var RECENT_MS = 6e4;
var ServerResolver = class {
  constructor(cacheFile, log) {
    this.cacheFile = cacheFile;
    this.log = log;
    try {
      if ((0, import_node_fs3.existsSync)(cacheFile)) this.cache = JSON.parse((0, import_node_fs3.readFileSync)(cacheFile, "utf8"));
    } catch {
      this.cache = {};
    }
  }
  cache = {};
  recent = /* @__PURE__ */ new Map();
  /**
   * Returns a usable IPv4 address for a server host, or undefined if none could be found. Asking
   * again soon gets the same answer: a subscription's servers often share one host, and a
   * server test would otherwise open two connections to public DNS servers for each of them.
   */
  async resolve(host) {
    if ((0, import_node_net5.isIP)(host)) return { ip: host, source: "address in link" };
    const recent = this.recent.get(host);
    if (recent && Date.now() - recent.at < RECENT_MS) return recent.result;
    const result = this.lookup(host);
    this.recent.set(host, { at: Date.now(), result });
    return result;
  }
  async lookup(host) {
    const name = encodeURIComponent(host);
    const sources = [
      ["Cloudflare DoH", viaDoh(`https://1.1.1.1/dns-query?name=${name}&type=A`, host)],
      ["Google DoH", viaDoh(`https://8.8.8.8/resolve?name=${name}&type=A`, host)],
      ["system DNS", viaSystem(host)]
    ];
    try {
      const result = await Promise.any(sources.map(([source, p]) => p.then((ip) => ({ ip, source }))));
      if (this.cache[host] !== result.ip) {
        this.cache[host] = result.ip;
        try {
          (0, import_node_fs3.writeFileSync)(this.cacheFile, JSON.stringify(this.cache, null, 2));
        } catch {
        }
      }
      return result;
    } catch (e) {
      const reasons = e instanceof AggregateError ? e.errors.map((err, i) => `${sources[i][0]}: ${err instanceof Error ? err.message : err}`) : [String(e)];
      const cached = this.cache[host];
      if (cached) {
        this.log(`Could not look up ${host} (${reasons.join("; ")}), using last known address ${cached}`, "warn");
        return { ip: cached, source: "last known address" };
      }
      this.log(`Could not look up ${host}: ${reasons.join("; ")}`, "warn");
      return void 0;
    }
  }
};

// src/main/hello.ts
var import_node_child_process4 = require("node:child_process");
var import_node_crypto4 = require("node:crypto");
var import_node_fs4 = require("node:fs");

// src/main/system.ts
var import_node_child_process3 = require("node:child_process");
var import_node_net6 = require("node:net");
var import_node_os2 = require("node:os");
var import_node_util3 = require("node:util");
var exec3 = (0, import_node_util3.promisify)(import_node_child_process3.execFile);
function powershell2(script) {
  return exec3("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script], {
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024
  });
}
function psQuote(s) {
  return "'" + s.replace(/'/g, "''") + "'";
}
async function stopOrphans(exe, folder) {
  const { stdout } = await powershell2(
    `$p = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq ${psQuote(exe)} -and "$($_.CommandLine)".Contains(${psQuote(folder)}) -and -not (Get-Process -Id $_.ParentProcessId -ErrorAction SilentlyContinue) }); $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; $p.Count`
  );
  return Number(stdout.trim()) || 0;
}
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = (0, import_node_net6.createServer)();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}
var INTERNET_SETTINGS = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
var REFRESH = `
Add-Type -Namespace Bridge -Name WinInet -MemberDefinition '[DllImport("wininet.dll")] public static extern bool InternetSetOption(System.IntPtr h, int o, System.IntPtr b, int l);'
[void][Bridge.WinInet]::InternetSetOption([System.IntPtr]::Zero, 39, [System.IntPtr]::Zero, 0)
[void][Bridge.WinInet]::InternetSetOption([System.IntPtr]::Zero, 37, [System.IntPtr]::Zero, 0)
`;
var RUN_ONCE = "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
var PROXY_CLEANUP_VALUE = "BridgeClearProxy";
function proxyCleanupCommand(port, settingsPath = INTERNET_SETTINGS) {
  return `powershell -w hidden -nop -c "$p='${settingsPath}';if((gp $p).ProxyServer -eq '127.0.0.1:${port}'){sp $p ProxyEnable 0}"`;
}
async function setSystemProxy(port) {
  const private172 = Array.from({ length: 16 }, (_, i) => `172.${16 + i}.*`).join(";");
  const bypass = `localhost;127.*;10.*;${private172};192.168.*;<local>`;
  await powershell2(`
Set-ItemProperty -Path '${RUN_ONCE}' -Name ${PROXY_CLEANUP_VALUE} -Value ${psQuote(proxyCleanupCommand(port))}
Set-ItemProperty -Path '${INTERNET_SETTINGS}' -Name ProxyEnable -Value 1
Set-ItemProperty -Path '${INTERNET_SETTINGS}' -Name ProxyServer -Value '127.0.0.1:${port}'
Set-ItemProperty -Path '${INTERNET_SETTINGS}' -Name ProxyOverride -Value '${bypass}'
${REFRESH}`);
}
async function clearSystemProxy(port) {
  await powershell2(`
Remove-ItemProperty -Path '${RUN_ONCE}' -Name ${PROXY_CLEANUP_VALUE} -ErrorAction SilentlyContinue
$s = Get-ItemProperty -Path '${INTERNET_SETTINGS}'
if ($s.ProxyServer -eq '127.0.0.1:${port}') {
  Set-ItemProperty -Path '${INTERNET_SETTINGS}' -Name ProxyEnable -Value 0
  ${REFRESH}
}`);
}
function hasInternetIpv6(realAdapter, interfaces = (0, import_node_os2.networkInterfaces)()) {
  return !!internetIpv6(realAdapter, interfaces);
}
function internetIpv6(realAdapter, interfaces = (0, import_node_os2.networkInterfaces)()) {
  return Object.entries(interfaces).filter(([name]) => realAdapter ? name === realAdapter : name !== "Bridge").flatMap(([, addresses]) => addresses ?? []).find((a) => a.family === "IPv6" && !a.internal && /^[23]/.test(a.address) && !/^(2001:0:|2002:)/i.test(a.address))?.address;
}
async function networkInfo() {
  try {
    const { stdout } = await powershell2(`
$phys = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up')
$metric = { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric }
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -ne 'Bridge' })
$best = $routes | Where-Object { $phys.ifIndex -contains $_.ifIndex } | Sort-Object $metric | Select-Object -First 1
if (-not $best) { $best = $routes | Sort-Object $metric | Select-Object -First 1 }
$dns = @()
if ($best) { $dns = @((Get-DnsClientServerAddress -InterfaceIndex $best.ifIndex -AddressFamily IPv4).ServerAddresses) }
$virtual = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'Bridge' -and ($phys.ifIndex -notcontains $_.ifIndex) -and $_.InterfaceDescription -notmatch 'Hyper-V|Loopback|Bluetooth|VirtualBox|VMware' })
# Only adapters that are up carry traffic; others may keep a stale default route
# (EZConnect's WireSock adapter does, even with EZConnect closed).
$others = @($virtual | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { "$($_.Name) ($($_.InterfaceDescription))" })
$tunnelRoutes = @($routes | Where-Object { $virtual.ifIndex -contains $_.ifIndex } | Sort-Object $metric)
$virtualRoute = $tunnelRoutes.Count -gt 0
# The other tool's adapter for "Other VPN" apps: prefer one that is up, else one holding a
# default route (it comes up when that tool connects, even after Bridge started).
$upTunnel = $tunnelRoutes | Where-Object { $i = $_.ifIndex; ($virtual | Where-Object ifIndex -eq $i).Status -eq 'Up' } | Select-Object -First 1
$otherIf = if ($upTunnel) { $upTunnel.InterfaceAlias } elseif ($tunnelRoutes.Count) { $tunnelRoutes[0].InterfaceAlias } else { ($virtual | Where-Object Status -eq 'Up' | Select-Object -First 1).Name }
$defaults = @($routes | Sort-Object $metric | ForEach-Object { "$($_.InterfaceAlias) (metric $(& $metric))" })
[pscustomobject]@{ alias = $best.InterfaceAlias; dns = $dns; others = $others; defaults = $defaults; virtualRoute = $virtualRoute; otherIf = $otherIf } | ConvertTo-Json -Compress`);
    const j = JSON.parse(stdout.trim() || "{}");
    const arr = (v) => Array.isArray(v) ? v : v ? [v] : [];
    const otherTunnels = arr(j.others);
    return {
      interfaceAlias: j.alias || void 0,
      dnsServers: arr(j.dns).filter((ip) => /^\d+\.\d+\.\d+\.\d+$/.test(ip)),
      otherTunnels,
      defaultRoutes: arr(j.defaults),
      bindPhysical: otherTunnels.length > 0 || !!j.virtualRoute,
      otherInterface: j.otherIf || void 0
    };
  } catch {
    return { dnsServers: [], otherTunnels: [], defaultRoutes: [], bindPhysical: false };
  }
}
async function setHostRoutes(ips, interfaceAlias, add) {
  if (!ips.length) return;
  const list3 = ips.map((ip) => psQuote(`${ip}/32`)).join(",");
  const alias = psQuote(interfaceAlias);
  await powershell2(
    add ? `foreach ($p in @(${list3})) { New-NetRoute -DestinationPrefix $p -InterfaceAlias ${alias} -NextHop 0.0.0.0 -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null }` : `foreach ($p in @(${list3})) { Remove-NetRoute -DestinationPrefix $p -InterfaceAlias ${alias} -Confirm:$false -ErrorAction SilentlyContinue }`
  );
}
async function flushDns() {
  await exec3("ipconfig", ["/flushdns"], { windowsHide: true }).catch(() => void 0);
}

// src/main/hello.ts
var RELAY_READY_MS = 5e3;
var NETWORK_MS = 4e3;
async function startHelloRelay(exe, style) {
  if (!exe || !(0, import_node_fs4.existsSync)(exe)) throw new Error("bridge-hello.exe not found; reinstall Bridge");
  const port = await freePort();
  const child = (0, import_node_child_process4.spawn)(exe, ["relay", String(port), String(style)], { windowsHide: true });
  child.stdin.on("error", () => void 0);
  child.stderr.resume();
  return new Promise((resolve, reject) => {
    const fail = (why) => {
      clearTimeout(timer);
      child.kill();
      reject(new Error(`bridge-hello.exe did not start (${why})`));
    };
    const timer = setTimeout(() => fail("no answer"), RELAY_READY_MS);
    child.once("error", (e) => fail(e.message));
    child.once("exit", (code) => fail(`exit code ${code}`));
    child.stdout.once("data", () => {
      clearTimeout(timer);
      child.stdout.resume();
      resolve({ port, stop: () => void child.kill() });
    });
  });
}
function networkCode(n) {
  const id = n.mac || (n.adapter ? `${n.adapter}|${n.gateway ?? ""}` : "");
  return id ? (0, import_node_crypto4.createHash)("sha256").update(id).digest("hex").slice(0, 12) : void 0;
}
function currentNetwork(exe) {
  if (!exe || !(0, import_node_fs4.existsSync)(exe)) return Promise.resolve(void 0);
  return new Promise(
    (resolve) => (0, import_node_child_process4.execFile)(exe, ["network"], { windowsHide: true, timeout: NETWORK_MS }, (_e, stdout) => {
      try {
        resolve(networkCode(JSON.parse(String(stdout))));
      } catch {
        resolve(void 0);
      }
    })
  );
}

// src/main/handoff.ts
var HANDOFF_MAX_ROUTES = 256;
function isPublicIPv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if ([a, b, Number(m[3]), Number(m[4])].some((n) => n > 255)) return false;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b < 128) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b < 32) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  return true;
}
function handoffCandidates(connections, known, limit = HANDOFF_MAX_ROUTES) {
  const shared = /* @__PURE__ */ new Set();
  const wanted = /* @__PURE__ */ new Set();
  for (const c of connections) {
    const ip = c.metadata.destinationIP;
    if (!ip || !isPublicIPv4(ip)) continue;
    if (c.chains?.[0] === "direct-other") {
      if (c.metadata.network === "udp") wanted.add(ip);
    } else shared.add(ip);
  }
  const room = Math.max(0, limit - known.size);
  return [...wanted].filter((ip) => !known.has(ip) && !shared.has(ip)).slice(0, room);
}

// src/main/mtu.ts
var import_node_child_process5 = require("node:child_process");
var HEADERS = 28;
var MAX_PAYLOAD = 1500 - HEADERS;
var MIN_PAYLOAD = 1200 - HEADERS;
var SMALL_PAYLOAD = 64;
var MIN_ADAPTER_MTU = 1280;
var VPN_HEADERS = 80;
var MTU_TARGETS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];
var windowsPing = (host, payload, source) => new Promise((resolve) => {
  const args = ["-n", "1", "-w", "1500", "-f", "-l", String(payload), ...source ? ["-S", source] : [], host];
  (0, import_node_child_process5.execFile)("ping", args, { windowsHide: true, timeout: 5e3 }, (_e, stdout) => resolve(/TTL=/i.test(String(stdout))));
});
async function fits(ping, host, payload, source) {
  return await ping(host, payload, source) || ping(host, payload, source);
}
function recommendMtu(pathMtu) {
  return pathMtu >= 1500 ? void 0 : Math.max(MIN_ADAPTER_MTU, pathMtu - VPN_HEADERS);
}
async function findPathMtu(targets, source, ping = windowsPing) {
  let target;
  for (const t of targets) {
    if (await fits(ping, t, SMALL_PAYLOAD, source)) {
      target = t;
      break;
    }
  }
  if (!target) throw new Error("No test address answered ping on this network, so the MTU can't be measured. Disconnect the VPN and try again.");
  const done = (payload) => ({ pathMtu: payload + HEADERS, target, recommended: recommendMtu(payload + HEADERS) });
  if (await fits(ping, target, MAX_PAYLOAD, source)) return done(MAX_PAYLOAD);
  if (!await fits(ping, target, MIN_PAYLOAD, source)) throw new Error("Even 1200-byte packets don't get through, so packet size isn't the problem here.");
  let low = MIN_PAYLOAD;
  let high = MAX_PAYLOAD;
  while (high - low > 1) {
    const middle = Math.floor((low + high) / 2);
    if (await fits(ping, target, middle, source)) low = middle;
    else high = middle;
  }
  return done(low);
}

// src/main/firefox.ts
var import_node_child_process6 = require("node:child_process");
var import_node_fs5 = require("node:fs");
var import_node_path2 = require("node:path");
var START_MS = 2e4;
var FIREFOX_CONNECT_MS = 6e4;
var FIREFOX_SIGN_IN = "Sign in to Firefox VPN first: Servers page, the Firefox VPN card";
var PING_AGAIN_MS = 10 * 60 * 1e3;
function isFirefox(s) {
  return !!s.firefox;
}
function portOf(listen, fallback) {
  const n = Number(listen?.split(":").pop());
  return Number.isInteger(n) && n > 0 ? n : fallback;
}
var FirefoxVpn = class {
  constructor(exe, dataDir, log) {
    this.exe = exe;
    this.dataDir = dataDir;
    this.log = log;
  }
  child;
  starting;
  token = "";
  panelPort = 10820;
  get installed() {
    return !!this.exe && (0, import_node_fs5.existsSync)(this.exe);
  }
  /** Starts the core if it isn't running, and waits until its control API answers. */
  ensure() {
    if (this.child && this.child.exitCode === null && this.token) return Promise.resolve();
    this.starting ??= this.start().finally(() => this.starting = void 0);
    return this.starting;
  }
  async start() {
    if (!this.installed) throw new Error("The Firefox VPN core (bridge-fox.exe) is missing; reinstall Bridge");
    (0, import_node_fs5.mkdirSync)(this.dataDir, { recursive: true });
    const tokenFile = (0, import_node_path2.join)(this.dataDir, "local-api.token");
    const before = (0, import_node_fs5.existsSync)(tokenFile) ? (0, import_node_fs5.statSync)(tokenFile).mtimeMs : 0;
    this.token = "";
    const child = (0, import_node_child_process6.spawn)(this.exe, ["-app", "-data-dir", this.dataDir], { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
    this.child = child;
    let failure = "";
    const onLine = (line) => {
      const text = line.trim();
      if (!text) return;
      if (text.startsWith("app-error:")) failure = text.slice("app-error:".length).trim();
      this.log(`[firefox] ${text}`);
    };
    for (const stream of [child.stdout, child.stderr]) {
      let rest = "";
      stream?.setEncoding("utf8");
      stream?.on("data", (chunk) => {
        const lines = (rest + chunk).split(/\r?\n/);
        rest = lines.pop() ?? "";
        lines.forEach(onLine);
      });
    }
    child.once("exit", (code) => {
      if (this.child === child) this.child = void 0;
      this.token = "";
      if (code) this.log(`Firefox VPN core stopped (exit code ${code})`, code === 3 ? "info" : "warn");
    });
    const deadline = Date.now() + START_MS;
    while (Date.now() < deadline) {
      if (child.exitCode !== null && child.exitCode !== 3) throw new Error(`The Firefox VPN core could not start${failure ? `: ${failure}` : ""}`);
      if ((0, import_node_fs5.existsSync)(tokenFile) && ((0, import_node_fs5.statSync)(tokenFile).mtimeMs > before || child.exitCode === 3)) {
        this.token = (0, import_node_fs5.readFileSync)(tokenFile, "utf8").trim();
        try {
          const config = JSON.parse((0, import_node_fs5.readFileSync)((0, import_node_path2.join)(this.dataDir, "config.json"), "utf8"));
          this.panelPort = portOf(config.dashboard?.listen, 10820);
        } catch {
          this.panelPort = 10820;
        }
        if (await this.call("GET", "/api/status").then(() => true, () => false)) return;
      }
      await new Promise((r) => setTimeout(r, 300));
    }
    throw new Error("The Firefox VPN core did not answer in time");
  }
  async call(method, path, body, timeoutMs = 15e3) {
    const res = await fetch(`http://127.0.0.1:${this.panelPort}${path}`, {
      method,
      // The core refuses every request but GET that doesn't say JSON (415 "requests must be JSON"),
      // even one without a body, such as removing an account.
      headers: { "X-Local-Token": this.token, ...method === "GET" ? {} : { "Content-Type": "application/json" } },
      body: body === void 0 ? void 0 : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs)
    });
    const text = await res.text();
    const json = text ? JSON.parse(text) : {};
    if (!res.ok) throw new Error(typeof json.error === "string" ? json.error : `Firefox VPN core: ${res.status} ${res.statusText}`);
    return json;
  }
  async api(method, path, body, timeoutMs) {
    await this.ensure();
    return this.call(method, path, body, timeoutMs);
  }
  async info() {
    if (!this.installed) return { installed: false, accounts: [], locations: [] };
    const [acc, loc] = await Promise.all([this.api("GET", "/api/accounts"), this.api("GET", "/api/locations").catch(() => [])]);
    const accounts = (acc.accounts ?? []).map((a) => {
      const usage = a.usage ?? {};
      return {
        id: String(a.id),
        email: String(a.email ?? a.name ?? ""),
        status: String(a.status ?? ""),
        active: !!a.active,
        unlimited: !!usage.unlimited,
        limitBytes: typeof usage.limit_bytes === "number" ? usage.limit_bytes : void 0,
        remainingBytes: typeof usage.remaining_bytes === "number" ? usage.remaining_bytes : void 0,
        resetAt: typeof usage.reset_at === "string" ? usage.reset_at : void 0
      };
    });
    const list3 = Array.isArray(loc) ? loc : loc.locations ?? [];
    const locations = list3.filter((l) => String(l.code ?? "").toUpperCase() !== "REC").map((l) => ({
      code: String(l.code ?? ""),
      name: String(l.name ?? l.code ?? ""),
      city: typeof l.city === "string" ? l.city : void 0,
      // -1 is a location that didn't answer, as Bridge shows a timeout everywhere.
      pingMs: typeof l.ping_ms === "number" ? l.ping_ms : l.ping_error ? -1 : void 0,
      recommended: !!l.recommended
    }));
    return { installed: true, accounts, locations: this.withSavedPings(locations), pinging: !!this.pingRun };
  }
  signInOf(j) {
    return {
      id: String(j.id),
      step: String(j.step),
      message: typeof j.message === "string" ? j.message : void 0,
      error: typeof j.error === "string" ? j.error : void 0,
      errorCode: typeof j.error_code === "string" ? j.error_code : void 0,
      captcha: typeof j.captcha === "string" && j.captcha.startsWith("data:image/") ? j.captcha : void 0
    };
  }
  /** Each location's last measured ping, kept across restarts of the core and of Bridge (see withSavedPings). */
  savedPings;
  get pingsFile() {
    return (0, import_node_path2.join)(this.dataDir, "bridge-pings.json");
  }
  /** The core forgets its pings when it restarts: a location it hasn't measured since shows the last one Bridge saw. */
  withSavedPings(locations) {
    if (!this.savedPings) {
      try {
        this.savedPings = JSON.parse((0, import_node_fs5.readFileSync)(this.pingsFile, "utf8"));
      } catch {
        this.savedPings = {};
      }
    }
    const saved = this.savedPings;
    let changed = false;
    const out = locations.map((l) => {
      if (l.pingMs !== void 0) {
        if (saved[l.code] !== l.pingMs) {
          saved[l.code] = l.pingMs;
          changed = true;
        }
        return l;
      }
      return saved[l.code] !== void 0 ? { ...l, pingMs: saved[l.code] } : l;
    });
    if (changed) {
      try {
        (0, import_node_fs5.mkdirSync)(this.dataDir, { recursive: true });
        (0, import_node_fs5.writeFileSync)(this.pingsFile, JSON.stringify(saved));
      } catch {
      }
    }
    return out;
  }
  pingRun;
  /** When Bridge last started measuring the locations (this run). */
  pingStartedAt = 0;
  get pinging() {
    return !!this.pingRun;
  }
  /**
   * Measures each location's real delay. Connected through Firefox VPN, the core measures through
   * its tunnel; otherwise it gets a pass of its own with the signed-in account (Arman 1.0.22,
   * Daemon.PingAll), so no connection is needed. Takes up to two minutes; a measurement already
   * running is shared. `fresh` also measures locations that were slow lately (the button).
   */
  pingLocations(fresh) {
    this.pingStartedAt = Date.now();
    this.pingRun ??= this.api("POST", "/api/locations/ping", { fresh }, 15e4).then(async () => {
      this.pingRun = void 0;
      return this.info();
    }).finally(() => this.pingRun = void 0);
    return this.pingRun;
  }
  /** Worth measuring by itself: an account that can connect, and no measurement in the last PING_AGAIN_MS. */
  async wantsPing() {
    if (!this.installed || this.pingRun || Date.now() - this.pingStartedAt < PING_AGAIN_MS) return false;
    const { accounts } = await this.info();
    return accounts.some((a) => a.status === "ready" || a.active);
  }
  async signIn(email, password) {
    await this.setThrough(void 0).catch(() => void 0);
    return this.signInOf(await this.api("POST", "/api/signin", { email, password }));
  }
  async signInStep(id) {
    return this.signInOf(await this.api("GET", `/api/signin/${encodeURIComponent(id)}`));
  }
  async signInAnswer(id, value) {
    return this.signInOf(await this.api("POST", `/api/signin/${encodeURIComponent(id)}`, { value }));
  }
  async signInCancel(id) {
    await this.api("DELETE", `/api/signin/${encodeURIComponent(id)}`).catch(() => void 0);
  }
  async removeAccount(id) {
    await this.api("DELETE", `/api/accounts/${encodeURIComponent(id)}`);
  }
  /** Sends everything the core dials through the local SOCKS proxy on `port` (another tunnel), or straight out again without one. */
  async setThrough(port) {
    const { config } = await this.api("GET", "/api/settings");
    const n = config?.network;
    if (!config || !n) {
      if (port) throw new Error("This Firefox VPN core can not run inside another tunnel");
      return;
    }
    const address = port ? `127.0.0.1:${port}` : "";
    if (!!n.upstream_proxy_enabled === !!port && (!port || n.upstream_proxy === address)) return;
    await this.api("PUT", "/api/settings", { config: { ...config, network: { ...n, upstream_proxy_enabled: !!port, upstream_proxy: address } } });
  }
  /**
   * Turns the proxy on (in `country`, or the recommended one) and returns its local SOCKS port once
   * a request gets through it; `ping` makes that request.
   */
  async connect(country, ping, cancelled, timeoutMs = FIREFOX_CONNECT_MS, through) {
    const { accounts } = await this.info();
    if (!accounts.some((a) => a.status === "ready" || a.active)) throw new Error(FIREFOX_SIGN_IN);
    await this.setThrough(through);
    await this.api("POST", "/api/location", { country: country ?? "" });
    if (cancelled()) throw new Error("Cancelled");
    await this.api("POST", "/api/power", { on: true });
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (cancelled()) throw new Error("Cancelled");
      const s = await this.api("GET", "/api/status");
      if (s.connect_failure) {
        const f = s.connect_failure;
        throw new Error(`Firefox VPN could not connect: ${typeof f === "string" ? f : String(f.message ?? f.code ?? "unknown reason")}`);
      }
      const port = portOf(s.proxy?.listen, 10810);
      if (await ping(port)) return port;
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error("Firefox VPN did not connect in time");
  }
  /** Turns the proxy off; the core keeps running for the Firefox VPN card. */
  async disconnect() {
    if (!this.child || !this.token) return;
    await this.call("POST", "/api/power", { on: false }).catch(() => void 0);
    await this.setThrough(void 0).catch(() => void 0);
  }
  /** Ends the core when Bridge quits. */
  async quit() {
    if (!this.child) return;
    await this.call("POST", "/api/app/exit", {}).catch(() => void 0);
    this.child?.stdin?.end();
  }
};

// src/main/publicconfigs.ts
var import_node_net7 = require("node:net");

// src/shared/publicscore.ts
var ENOUGH_MBPS = 50;
var ENOUGH_UP_MBPS = 4;
var SLOW_PING_MS = 1500;
function publicScore(s) {
  if (s.latency === void 0 || s.latency < 0) return 0;
  const m = s.publicConfig ?? {};
  const speed = Math.min(m.downMbps ?? 0.2, ENOUGH_MBPS);
  const kept = m.probes ? 1 - (m.lost ?? 0) / m.probes : 1;
  const open2 = m.sites?.of ? Math.max(m.sites.ok / m.sites.of, 0.05) : 1;
  const up = m.upMbps === void 0 ? 1 : Math.max(Math.min(m.upMbps / ENOUGH_UP_MBPS, 1), 0.15);
  return up * (speed / (1 + (s.latency + (m.jitterMs ?? 0)) / 400)) * kept ** 3 * open2 * (s.latency > SLOW_PING_MS ? 0.1 : 1);
}

// src/main/publicconfigs.ts
var PUBLIC_TEST_MAX = 400;
var PUBLIC_SAMPLE_MAX = 36;
var PUBLIC_SAMPLE_WORKERS = 5;
var PUBLIC_SAMPLE_BYTES = 1e6;
var PUBLIC_SAMPLE_MS = 2500;
var PUBLIC_MEASURE_MAX = 16;
var PUBLIC_MEASURE_BYTES = 4e6;
var PUBLIC_MEASURE_MS = 4e3;
var PUBLIC_UP_BYTES = 15e5;
var PUBLIC_UP_MS = 6e3;
var PUBLIC_WATCH_WORKERS = 8;
var PUBLIC_WATCH_MS = 1e4;
var PUBLIC_LOST_MAX = 0.3;
var PUBLIC_KEEP = 12;
var SLOW_PING_MS2 = 1500;
var STRONG_SHARE = 0.8;
var MAX_LINKS_PER_LIST = 5e3;
var SOURCES = [
  { repo: "barry-far/V2ray-Config", path: "Splitted-By-Protocol/vless.txt" },
  { repo: "barry-far/V2ray-Config", path: "Splitted-By-Protocol/trojan.txt" },
  { repo: "Danialsamadi/v2go", path: "Sub1.txt" },
  { repo: "Rayan-Config/C-Sub", path: "configs/proxy.txt" },
  // Gathered from Telegram channels.
  { repo: "Surfboardv2ray/TGParse", path: "splitted/mixed" },
  { repo: "hamedcode/port-based-v2ray-configs", path: "sub/vless.txt" },
  { repo: "nyeinkokoaung404/V2ray-Configs", path: "All_Configs_Sub.txt" },
  { repo: "mahdibland/V2RayAggregator", branch: "master", path: "Eternity.txt" }
];
var where = ({ repo, branch = "main", path }) => [`https://raw.githubusercontent.com/${repo}/${branch}/${path}`, `https://cdn.jsdelivr.net/gh/${repo}@${branch}/${path}`];
var PUBLIC_SOURCE_LISTS = SOURCES.map(where);
var PUBLIC_CLEAN_LIST = where({ repo: "m4hdisa/Bridge-configs", path: "clean.txt" });
var PUBLIC_CLOUDFLARE_LIST = where({ repo: "m4hdisa/Bridge-configs", path: "cloudflare.txt" });
var PUBLIC_ANONYMOUS_LIST = where({ repo: "4n0nymou3/multi-proxy-config-fetcher", path: "configs/proxy_configs_tested.txt" });
var COLLECTOR_EXTRA_LISTS = [
  "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
  "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/mix",
  // MahsaNG's free lists, one set per operator (MCI, MTN).
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_1.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_2.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_3.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mtn/sub_4.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_1.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_2.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_3.txt",
  "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/refs/heads/main/mci/sub_4.txt",
  // Lists Derafsh (MIT, Mehinator/Derafsh) found to work best from Iran, and its own tested list.
  "https://raw.githubusercontent.com/Mehinator/Derafsh/main/derafsh_servers.txt",
  "https://raw.githubusercontent.com/mhcfpTopic/config/main/xray_final.txt",
  "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/Tested.txt",
  "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/vless_servers.txt",
  "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/trojan_servers.txt",
  "https://raw.githubusercontent.com/rzashakeri/v2ray-configs/main/configs/all.txt",
  "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
  "https://raw.githubusercontent.com/kfwle/sub/main/212.txt",
  "https://raw.githubusercontent.com/iampedii/whitedns-sub/refs/heads/main/base64.txt",
  "https://raw.githubusercontent.com/iampedii/whitedns-sub/refs/heads/main/cloudflare-base64.txt",
  "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/refs/heads/main/configs/proxy_configs_tested.txt",
  "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
  "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
  "https://raw.githubusercontent.com/v2FreeHub/v2hub-configs/refs/heads/main/Sub-AutoUpdate",
  "https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt",
  "https://raw.githubusercontent.com/luxxuria/harvester/refs/heads/main/speed_tested.txt",
  "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
  "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/refs/heads/main/all_configs.txt",
  "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
  "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
  "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
  "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
  "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
  "https://raw.githubusercontent.com/HnCgs/HomayounConfigs/refs/heads/main/configs.txt"
].map((url) => [url]);
function publicKey(s) {
  const t = s.outbound.transport;
  const x = s.xray?.streamSettings;
  const front = x?.wsSettings ?? x?.httpupgradeSettings ?? x?.xhttpSettings;
  const host = t?.headers?.Host ?? t?.host ?? front?.host;
  return host ? `${s.server}:${s.port}|${host}|${t?.path ?? t?.service_name ?? front?.path ?? ""}` : `${s.server}:${s.port}`;
}
function middleOf(values) {
  return [...values].sort((a, b) => a - b)[Math.floor((values.length - 1) / 2)];
}
function rankPublic(found) {
  const score = (f) => publicScore({ latency: f.latency, publicConfig: f });
  return [...found].sort((a, b) => score(b) - score(a) || a.latency - b.latency);
}
function pickSample(answering2, latency, max) {
  const held = answering2.filter((s) => s.publicConfig).slice(0, Math.floor(max / 2));
  const others = answering2.filter((s) => !held.includes(s));
  const near = spreadOut(others, Math.ceil((max - held.length) / 2));
  const far = others.filter((s) => !near.includes(s) && latency.get(s.id) <= SLOW_PING_MS2);
  const places = max - held.length - near.length;
  const even = far.length <= places ? far : Array.from({ length: places }, (_, i) => far[Math.floor(i * far.length / places)]);
  const picked = [...held, ...near, ...even];
  return [...picked, ...others.filter((s) => !picked.includes(s))].slice(0, max);
}
async function fetchPublicLinks(get, log, sources = [PUBLIC_CLEAN_LIST, PUBLIC_CLOUDFLARE_LIST, PUBLIC_ANONYMOUS_LIST, ...PUBLIC_SOURCE_LISTS]) {
  const lists = await Promise.all(
    sources.map(async (urls) => {
      for (const url of urls) {
        try {
          const links = extractLinks(await get(url));
          if (links.length) return links.slice(0, MAX_LINKS_PER_LIST);
        } catch (e) {
          log(`Public configs: ${new URL(url).hostname} didn't answer (${e instanceof Error ? e.message : e})`);
        }
      }
      return [];
    })
  );
  const from = (...urls) => [...new Set(urls.flatMap((u) => lists[sources.indexOf(u)] ?? []))];
  return { links: [...new Set(lists.flat())], first: [from(PUBLIC_CLEAN_LIST, PUBLIC_CLOUDFLARE_LIST), from(PUBLIC_ANONYMOUS_LIST)].filter((l) => l.length) };
}
function isPrivateAddress(ip) {
  if ((0, import_node_net7.isIP)(ip) === 6) return /^(::1?$|f[cd]|fe[89ab]|::ffff:)/i.test(ip);
  const [a, b] = ip.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || a === 100 && b >= 64 && b <= 127 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168 || a >= 224;
}
var LOCAL_HOST = /(^|\.)(localhost|local|lan|internal|home|ir)$/i;
function publicRefusal(s) {
  if (s.warp) return "a WARP config";
  const host = s.server.replace(/^\[|\]$/g, "");
  if ((0, import_node_net7.isIP)(host) ? isPrivateAddress(host) : LOCAL_HOST.test(host) || !host.includes(".")) return "a local or Iranian address";
  const o = s.outbound;
  if (s.protocol === "vmess" && /^(none|zero)$/.test(o.security ?? "")) return "not encrypted";
  if (s.protocol === "shadowsocks" && /^(none|plain)$/.test(o.method ?? "")) return "not encrypted";
  const xray = s.xray;
  if (o.tls?.insecure || xray?.streamSettings?.tlsSettings?.allowInsecure) return "doesn't check the server's certificate";
  if ((s.protocol === "vless" || s.protocol === "trojan") && !o.tls?.enabled && (!xray || needsRelay(xray))) return "not encrypted";
  return void 0;
}
function spreadOut(servers, max) {
  const ranges = /* @__PURE__ */ new Map();
  const protocols = /* @__PURE__ */ new Map();
  const picked = [];
  for (const s of servers) {
    if (picked.length >= max) break;
    const range = (0, import_node_net7.isIP)(s.server) === 4 ? s.server.split(".").slice(0, 3).join(".") : s.server;
    if ((ranges.get(range) ?? 0) >= 2 || (protocols.get(s.protocol) ?? 0) >= Math.ceil(max / 2)) continue;
    ranges.set(range, (ranges.get(range) ?? 0) + 1);
    protocols.set(s.protocol, (protocols.get(s.protocol) ?? 0) + 1);
    picked.push(s);
  }
  return [...picked, ...servers.filter((s) => !picked.includes(s))].slice(0, max);
}
function shuffled(items, random) {
  const a = [...items];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
function isStrong(s) {
  return !!s.outbound.tls?.enabled || !!s.xray?.streamSettings?.security || s.protocol === "hysteria2" || s.protocol === "tuic";
}
function choosePublicCandidates(links, skip, max = PUBLIC_TEST_MAX, random = Math.random, first = []) {
  if (first.length) {
    const chosen = [];
    const held = new Set(skip);
    for (const list3 of first) {
      for (const s of choosePublicCandidates(list3, held, Math.floor(max / 2 / first.length), random)) {
        chosen.push(s);
        held.add(publicKey(s));
      }
    }
    return [...chosen, ...choosePublicCandidates(links, held, max - chosen.length, random)];
  }
  const seen = new Set(skip);
  const usable = [];
  for (const link of shuffled(links, random)) {
    if (!/^(vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\//i.test(link)) continue;
    try {
      const s = parseLink(link);
      const key = publicKey(s);
      if (seen.has(key) || publicRefusal(s)) continue;
      seen.add(key);
      usable.push(s);
    } catch {
    }
  }
  const strong = usable.filter(isStrong);
  const rest = usable.filter((s) => !isStrong(s));
  const leading = strong.slice(0, Math.ceil(max * STRONG_SHARE));
  const others = rest.slice(0, max - leading.length);
  return [...leading, ...others, ...strong.slice(leading.length)].slice(0, max);
}

// src/main/warpplus.ts
var import_node_https = require("node:https");
var import_node_tls3 = require("node:tls");
var API_HOSTS = ["api.devices.cloudflare.com", "api.cloudflareclient.com"];
var API_VERSION = "v0a4471";
var CLIENT_VERSION = "a-6.35-4471";
var TIMEOUT_MS = 15e3;
var WarpApiError = class extends Error {
};
function isWarpKey(key) {
  return /^[A-Za-z0-9]{8}-[A-Za-z0-9]{8}-[A-Za-z0-9]{8}$/.test(key);
}
function warpCredentials(identity) {
  const field = (name) => identity.match(new RegExp(`^${name}\\s*=\\s*"([^"]+)"`, "m"))?.[1];
  const deviceId = field("device_id");
  const token = field("access_token");
  if (!deviceId || !token) throw new Error("The WARP account file is incomplete");
  return { deviceId, token };
}
function accountInfo(body) {
  const accountType = body.account_type ?? "free";
  const premiumData = Number(body.premium_data) || 0;
  return { accountType, plus: premiumData > 0 || !["free", "team"].includes(accountType), license: body.license, premiumData };
}
function apiErrorText(body) {
  try {
    const message = JSON.parse(body).errors?.[0]?.message;
    return message || void 0;
  } catch {
    return void 0;
  }
}
function open(host, port) {
  const options = { servername: host, ALPNProtocols: ["http/1.1"], minVersion: "TLSv1.2", maxVersion: "TLSv1.2" };
  if (!port) return Promise.resolve((0, import_node_tls3.connect)({ host, port: 443, ...options }));
  return socksDialer(port, host)().then((socket) => (0, import_node_tls3.connect)({ socket, ...options }));
}
function callHost(host, cred, method, data, port, under) {
  return open(host, port).then(
    (socket) => new Promise((resolve, reject) => {
      const req = (0, import_node_https.request)(
        {
          host,
          method,
          path: `/${API_VERSION}/reg/${encodeURIComponent(cred.deviceId)}/account${under}`,
          createConnection: () => socket,
          headers: {
            "User-Agent": "okhttp/3.12.1",
            "CF-Client-Version": CLIENT_VERSION,
            Authorization: `Bearer ${cred.token}`,
            ...data ? { "Content-Type": "application/json; charset=UTF-8", "Content-Length": Buffer.byteLength(data) } : {}
          }
        },
        (res) => {
          let body = "";
          res.setEncoding("utf8");
          res.on("data", (d) => body += d);
          res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
          res.on("error", reject);
        }
      );
      req.setTimeout(TIMEOUT_MS, () => req.destroy(new Error("timed out")));
      req.on("error", reject);
      socket.once("error", reject);
      req.end(data);
    })
  );
}
async function call(cred, method, data, port, under = "") {
  let lastError;
  for (const host of API_HOSTS) {
    try {
      const { status, body } = await callHost(host, cred, method, data, port, under);
      if (status >= 200 && status < 300) return body;
      if (status === 403 && !apiErrorText(body)) {
        lastError = new Error(`HTTP ${status}`);
        continue;
      }
      throw new WarpApiError(apiErrorText(body) ?? `HTTP ${status}`);
    } catch (e) {
      if (e instanceof WarpApiError) throw e;
      lastError = e;
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}
async function getWarpAccount(cred, port) {
  return accountInfo(JSON.parse(await call(cred, "GET", void 0, port)));
}
async function putWarpLicense(cred, license, port) {
  await call(cred, "PUT", JSON.stringify({ license }), port);
}

// src/main/waytest.ts
var import_node_dgram3 = require("node:dgram");
var import_node_net8 = require("node:net");
var import_node_tls4 = require("node:tls");

// src/shared/ways.ts
var FREE_KINDS = ["psiphon", "lantern", "opera", "veepn", "onevpn", "vpngate", "tor"];
var WAY_NAMES = {
  warp: "WARP",
  firefox: "Firefox VPN",
  opera: "Opera",
  veepn: "VeePN",
  onevpn: "1VPN",
  vpngate: "VPN Gate",
  tor: "Tor",
  psiphon: "Psiphon",
  lantern: "Lantern",
  friend: "Psiphon through a friend",
  google: "Google relay",
  dns: "DNS tunnel"
};
var RELAYS = ["none", "warp", "opera", "veepn", "tor"];
function relayOrder(inner, last, dead, seen = {}) {
  if (inner === "lantern") return ["none"];
  const all = RELAYS.filter((r) => r !== inner);
  const rank = (r) => r === dead ? 5 : r === "none" ? 0 : r === last ? 1 : seen[r] ? 2 : seen[r] === void 0 ? 3 : 4;
  return all.map((r, i) => ({ r, i })).sort((a, b) => rank(a.r) - rank(b.r) || a.i - b.i).map((x) => x.r);
}
var AUTO_FREE_ORDER = ["warp", "psiphon", "opera", "veepn", "onevpn", "lantern", "vpngate", "tor"];
function autoOrder(last) {
  const first = last && AUTO_FREE_ORDER.includes(last) ? [last] : [];
  return [...first, ...AUTO_FREE_ORDER.filter((k) => k !== last)];
}
var THROUGH_KINDS = ["warp", "firefox", ...FREE_KINDS];
var isThrough = (v) => v === "" || v === "auto" || THROUGH_KINDS.includes(v);
function hopsKey(hops) {
  return hops.map((h) => `${h.kind}${h.serverId ? `:${h.serverId}` : ""}${h.location ? `@${h.location}` : ""}`).join(">");
}
function wayScore(t) {
  if (t.state !== "ok" || t.pingMs === void 0) return 0;
  const speed = Math.min(t.mbps ?? 0.2, 50);
  const open2 = t.sites?.length ? t.sites.reduce((n, s) => n + (s.state === "ok" ? 1 : s.state === "refused" ? 0.3 : 0), 0) / t.sites.length : 1;
  const kept = t.probes ? 1 - (t.lost ?? 0) / t.probes : 1;
  return speed / (1 + (t.pingMs + (t.jitterMs ?? 0)) / 400) * open2 * kept ** 3 * (t.udp ? 1.2 : 1);
}
function bestWay(tries) {
  let best;
  for (let i = 0; i < tries.length; i++) if (wayScore(tries[i]) > (best === void 0 ? 0 : wayScore(tries[best]))) best = i;
  return best;
}

// src/main/waytest.ts
var SITES = [
  { name: "YouTube", host: "www.youtube.com", path: "/generate_204", ok: [204] },
  { name: "Telegram", host: "web.telegram.org", path: "/", ok: [200, 301, 302] },
  { name: "Instagram", host: "www.instagram.com", path: "/robots.txt", ok: [200] },
  { name: "ChatGPT", host: "api.openai.com", path: "/v1/models", ok: [401] },
  { name: "Discord", host: "discord.com", path: "/api/v9/gateway", ok: [200] }
];
var SITE_MS = 7e3;
async function siteStatus(port, host, path) {
  const raw = await socksDialer(port, host)();
  return new Promise((resolve) => {
    const s = (0, import_node_tls4.connect)({ socket: raw, servername: host, ALPNProtocols: ["http/1.1"], ...trustFor(port) });
    const end = (status) => {
      clearTimeout(timer);
      s.destroy();
      raw.destroy();
      resolve(status);
    };
    const timer = setTimeout(end, SITE_MS);
    let head = "";
    s.once("secureConnect", () => s.write(`GET ${path} HTTP/1.1\r
Host: ${host}\r
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r
Accept: */*\r
Connection: close\r
\r
`));
    s.on("data", (d) => {
      head += d.toString("latin1");
      const status = head.match(/^HTTP\/1\.[01] (\d{3})/);
      if (status) end(Number(status[1]));
    });
    s.once("error", () => end());
    s.once("close", () => end());
  });
}
async function opensBlocked(port) {
  const asked = SITES.map(async ({ host, path }) => {
    if (await Promise.race([siteStatus(port, host, path).catch(() => void 0), new Promise((r) => setTimeout(() => r(void 0), SITE_MS + 2e3))]) === void 0) throw new Error("dead");
  });
  return Promise.any(asked).then(() => true, () => false);
}
async function checkSites(port) {
  return Promise.all(
    SITES.map(async ({ name, host, path, ok }) => {
      let status;
      const began = Date.now();
      for (let i = 0; i < 2 && status === void 0 && Date.now() - began < SITE_MS / 2; i++) {
        status = await Promise.race([siteStatus(port, host, path).catch(() => void 0), new Promise((r) => setTimeout(() => r(void 0), SITE_MS + 2e3))]);
      }
      return { name, state: status === void 0 ? "dead" : ok.includes(status) ? "ok" : "refused" };
    })
  );
}
var QUESTION = Buffer.from("4252010000010000000000000765 78616d706c6503636f6d0000010001".replace(" ", ""), "hex");
function refusesUdp(port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const s = (0, import_node_net8.connect)({ host: "127.0.0.1", port });
    const end = (refused) => {
      clearTimeout(timer);
      s.destroy();
      resolve(refused);
    };
    const timer = setTimeout(() => end(false), timeoutMs);
    s.once("error", () => end(false));
    s.once("close", () => end(false));
    s.once("connect", () => s.write(Buffer.from([5, 1, 0])));
    let got = Buffer.alloc(0);
    let asked = false;
    s.on("data", (d) => {
      got = Buffer.concat([got, d]);
      if (!asked && got.length >= 2) {
        if (got[1] !== 0) return end(false);
        asked = true;
        got = got.subarray(2);
        s.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]));
      }
      if (asked && got.length >= 2) end(got[1] !== 0);
    });
  });
}
function checkUdp(port, timeoutMs = 3e3) {
  return new Promise((resolve) => {
    const control = (0, import_node_net8.connect)({ host: "127.0.0.1", port });
    const udp = (0, import_node_dgram3.createSocket)("udp4");
    let again;
    let over = false;
    const end = (ok) => {
      if (over) return;
      over = true;
      clearTimeout(timer);
      clearInterval(again);
      control.destroy();
      udp.close();
      resolve(ok);
    };
    const timer = setTimeout(() => end(false), timeoutMs);
    control.once("error", () => end(false));
    control.once("close", () => end(false));
    udp.on("error", () => end(false));
    udp.on("message", (m) => m.length > 12 && m.readUInt16BE(10) === QUESTION.readUInt16BE(0) && end(true));
    let got = Buffer.alloc(0);
    let asked = false;
    control.once("connect", () => control.write(Buffer.from([5, 1, 0])));
    control.on("data", (d) => {
      got = Buffer.concat([got, d]);
      if (!asked && got.length >= 2) {
        if (got[1] !== 0) return end(false);
        asked = true;
        got = got.subarray(2);
        control.write(Buffer.from([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]));
      }
      if (asked && !again && got.length >= 10) {
        if (got[1] !== 0 || got[3] !== 1) return end(false);
        const to = got.readUInt16BE(8);
        const ask = () => udp.send(Buffer.concat([Buffer.from([0, 0, 0, 1, 8, 8, 8, 8, 0, 53]), QUESTION]), to, "127.0.0.1");
        ask();
        again = setInterval(ask, 1200);
      }
    });
  });
}
async function watchTunnel(port, until, everyMs, stopped, misses = 3) {
  const times = [];
  let lost = 0;
  let missed = 0;
  do {
    const at = Date.now();
    const ms = await quickPing(port, 4e3);
    if (ms === void 0) {
      lost++;
      missed++;
    } else {
      missed = 0;
      times.push(ms);
    }
    if (missed >= misses) return { times, lost, cut: true };
    while (Date.now() - at < everyMs && Date.now() < until && !stopped()) await new Promise((r) => setTimeout(r, 100));
  } while ((Date.now() < until || missed > 0) && !stopped());
  return { times, lost, cut: !times.length };
}
function jitterOf(times) {
  if (times.length < 3) return void 0;
  return Math.round(times.slice(1).reduce((sum, t, i) => sum + Math.abs(t - times[i]), 0) / (times.length - 1));
}
var OUTER_MS = 4e4;
var INNER_MS = 25e3;
var OPEN_MS = 9e4;
var ENOUGH_MS = 6e4;
var ENOUGH = 3;
var AT_ONCE = 8;
var FINALISTS = 3;
var HOLD_MS = 2e4;
var CONFIRM_HOLD_MS = 5e3;
var ALONE_MS = 75e3;
var WARP_FIRST_MS = 12e3;
var INSIDE_LATER_MS = 45e3;
var UP_BYTES = 3e6;
var UP_MS = 4e3;
var DOWN_BYTES = 3e6;
var DOWN_MS = 2500;
var RETRY_WITHIN_MS = 25e3;
async function release(t) {
  if (--t.users > 0) return;
  await t.opened.stop();
  if (t.below) await release(t.below);
}
var middleOf2 = (times) => [...times].sort((a, b) => a - b)[Math.floor(times.length / 2)];
async function runWayTest(test, host) {
  const { tries } = test;
  const { stopped, show } = host;
  const began = Date.now();
  let extra = 0;
  const late = () => Date.now() > extra && Date.now() - began > (tries.filter((x) => x.state === "ok").length >= ENOUGH ? ENOUGH_MS : OPEN_MS);
  const label = (x) => x.hops.map(host.name).join(" > ");
  const usesFirefox = (x) => x.hops.some((h) => h.kind === "firefox");
  let measuring = Promise.resolve();
  const oneAtATime = (work) => {
    const next = measuring.then(work, work);
    measuring = next.catch(() => void 0);
    return next;
  };
  let busy = 0;
  const withSlot = async (work) => {
    while (busy >= AT_ONCE && !stopped()) await new Promise((r) => setTimeout(r, 100));
    busy++;
    try {
      return await work();
    } finally {
      busy--;
    }
  };
  const podium = [];
  const keep = async (x, t) => {
    if (usesFirefox(x)) return;
    t.users++;
    podium.push({ x, t });
    podium.sort((a, b) => wayScore(b.x) - wayScore(a.x));
    for (const out of podium.splice(FINALISTS)) await release(out.t);
  };
  const check = async (x, port, outer) => {
    const first = await watchTunnel(port, Date.now() + 600, 200, stopped, 3);
    if (!first.times.length) throw new Error("connected, but nothing got through");
    x.pingMs = Math.round(middleOf2(first.times));
    [x.sites, x.udp, x.exit] = await Promise.all([checkSites(port), checkUdp(port), quickExit(port).catch(() => void 0)]);
    show();
    if (x.sites.every((c) => c.state === "dead")) throw new Error("connected, but no blocked site opened through it");
    await oneAtATime(async () => {
      if (stopped()) return;
      const top = tries.map(wayScore).sort((a, b) => b - a)[FINALISTS - 1] ?? 0;
      const fastest = outer?.mbps === void 0 ? 50 : outer.mbps * 2;
      if (wayScore({ ...x, state: "ok", mbps: fastest }) < top) return void (x.slower = true);
      x.state = "measuring";
      show();
      x.mbps = await quickDown(port, DOWN_BYTES, DOWN_MS);
    });
    x.probes = first.times.length + first.lost;
    x.lost = first.lost;
    x.jitterMs = jitterOf(first.times);
    x.state = "ok";
  };
  const tryOnce = async (x, outer, isOpen) => {
    const at = Date.now();
    const until = at + (outer ? INNER_MS : OUTER_MS);
    const off = () => stopped() || late() || Date.now() > until;
    x.state = "connecting";
    show();
    let t;
    if (outer) outer.t.users++;
    try {
      const opened2 = await host.open(x.hops[x.hops.length - 1], { through: outer?.t.opened.port, inside: outer && x.hops[0].kind, cancelled: off });
      t = { opened: opened2, at: Date.now(), users: 1, below: outer?.t };
      x.readyMs = t.at - at;
      x.via = opened2.via;
      isOpen?.();
      await check(x, opened2.port, outer?.x);
    } catch (e) {
      x.state = "fail";
      x.error = off() && !t ? "did not open in time" : e instanceof Error ? e.message : String(e);
    }
    const state = x.state;
    if (!stopped()) {
      const sites = x.sites?.filter((c) => c.state === "ok").length;
      host.log(
        `Full test: ${label(x)}: ${state === "ok" ? "works" : `failed (${x.error})`}${x.pingMs === void 0 ? "" : `, ready in ${((x.readyMs ?? 0) / 1e3).toFixed(1)} s${x.via ? ` (${x.via})` : ""}, ${x.pingMs} ms, ${x.slower ? "speed not measured, too far behind" : `down ${x.mbps ?? "?"} Mbps`}, ${sites}/${x.sites?.length} sites, UDP ${x.udp ? "yes" : "no"}, exit ${x.exit ?? "?"}`}`
      );
      show();
    }
    if (state === "ok") return t;
    if (t) await release(t);
    else if (outer) await release(outer.t);
    return void 0;
  };
  let warpOpened = !tries.some((x) => x.hops[0].kind === "warp");
  const group = async (kind, firefoxFree) => {
    if (kind !== "warp") {
      const until = Date.now() + WARP_FIRST_MS;
      await gaveUp(() => warpOpened || stopped() || Date.now() > until);
      if (stopped()) return;
    }
    const alone = tries.find((x2) => x2.hops.length === 1 && x2.hops[0].kind === kind);
    const inner = tries.filter((x2) => x2.hops.length === 2 && x2.hops[0].kind === kind);
    const x = alone ?? { hops: inner[0].hops.slice(0, 1), state: "waiting" };
    const at = Date.now();
    let t = await tryOnce(x, void 0, () => kind === "warp" && (warpOpened = true));
    if (!t && !stopped() && !late() && Date.now() - at < RETRY_WITHIN_MS) {
      const { hops } = x;
      for (const key of Object.keys(x)) delete x[key];
      Object.assign(x, { hops, again: true });
      t = await tryOnce(x);
    }
    if (kind === "warp") warpOpened = true;
    if (stopped()) return;
    if (!t) {
      for (const i of inner) Object.assign(i, { state: "fail", error: `${host.name(x.hops[0])} didn't work` });
      return show();
    }
    const tunnel = t;
    if (alone) await keep(x, tunnel);
    await Promise.all(
      inner.map(async (i) => {
        const firefox = i.hops[1].kind === "firefox";
        if (firefox) await Promise.race([firefoxFree, gaveUp(() => stopped() || late())]);
        const work = async () => {
          if (stopped()) return;
          if (late()) return void (i.state = "skipped");
          const opened2 = await tryOnce(i, { x, t: tunnel });
          if (!opened2) return;
          await keep(i, opened2);
          await release(opened2);
        };
        await (firefox ? oneFirefox(work) : withSlot(work));
      })
    );
    await release(tunnel);
    show();
  };
  let firefoxTurn = Promise.resolve();
  const oneFirefox = (work) => {
    const next = firefoxTurn.then(work);
    firefoxTurn = next.catch(() => void 0);
    return next;
  };
  host.log(`Full test: ${tries.length} way(s)`);
  show();
  const kinds = [...new Set(tries.map((x) => x.hops[0].kind))];
  const own = kinds.includes("firefox") ? group("firefox", Promise.resolve()) : Promise.resolve();
  await Promise.all([own, ...kinds.filter((k) => k !== "firefox").map((k) => group(k, own))]);
  if (stopped()) return;
  if (podium.length) {
    test.step = "hold";
    for (const { x } of podium) x.state = "holding";
    show();
    for (const { x, t } of podium) if (!stopped()) x.upMbps = await quickUp(t.opened.port, UP_BYTES, UP_MS) || void 0;
    await Promise.all(podium.map(({ x, t }) => hold(x, t.opened.port, t.at)));
    for (const { t } of podium) await release(t);
    podium.length = 0;
  }
  if (stopped()) return;
  const warp = tries.find((x) => x.hops.length === 1 && x.hops[0].kind === "warp");
  if (warp && (warp.state === "fail" || warp.state === "cut")) {
    test.step = "alone";
    await tryAlone(warp);
    if (stopped()) return;
  }
  test.step = "confirm";
  for (let best = bestWay(tries); best !== void 0 && !stopped(); best = bestWay(tries)) {
    test.best = best;
    show();
    if (await reopens(tries[best].hops)) {
      test.confirmed = true;
      return host.log(`Full test: the best way here is ${label(tries[best])}, confirmed with a second connection`);
    }
    if (stopped()) return;
    Object.assign(tries[best], { state: "fail", error: "worked once, but not when opened again" });
    test.best = void 0;
  }
  if (stopped()) return;
  host.log("Full test: no way got through on this network now", "warn");
  test.error = "No way got through on this network right now. Try again in a few minutes, or on another connection.";
  async function hold(x, port, openedAt) {
    const held = await watchTunnel(port, Math.max(Date.now() + 6e3, openedAt + HOLD_MS), 1e3, stopped);
    if (stopped()) return;
    x.probes = (x.probes ?? 0) + held.times.length + held.lost;
    x.lost = (x.lost ?? 0) + held.lost;
    x.jitterMs = jitterOf(held.times) ?? x.jitterMs;
    if (held.times.length) x.pingMs = Math.round(middleOf2(held.times));
    x.state = held.cut ? "cut" : "ok";
    host.log(`Full test: ${label(x)}: ${held.cut ? "was cut" : "stayed up"}, up ${x.upMbps ?? "?"} Mbps, lost ${x.lost}/${x.probes}`);
    show();
  }
  async function tryAlone(x) {
    const { hops } = x;
    host.log(`Full test: ${label(x)} ${x.state === "cut" ? "was cut" : "failed"} while other ways were being tested, so it is tried once more alone`);
    for (let i = 0; i < 2 && !stopped(); i++) {
      for (const key of Object.keys(x)) delete x[key];
      Object.assign(x, { hops, again: true, state: "connecting" });
      show();
      const at = Date.now();
      let opened2;
      try {
        opened2 = await host.open(hops[0], { patient: true, cancelled: () => stopped() || Date.now() - at > ALONE_MS });
        const openedAt = Date.now();
        x.readyMs = openedAt - at;
        x.via = opened2.via;
        await check(x, opened2.port);
        x.state = "holding";
        show();
        x.upMbps = await quickUp(opened2.port, UP_BYTES, UP_MS) || void 0;
        await hold(x, opened2.port, openedAt);
        if (x.state === "ok") return void await insideAlone(x, opened2, openedAt);
      } catch (e) {
        if (stopped()) return;
        x.state = "fail";
        x.error = e instanceof Error ? e.message : String(e);
        host.log(`Full test: ${label(x)}: failed alone too (${x.error})`);
        show();
        if (!opened2) return;
      } finally {
        await opened2?.stop();
      }
    }
  }
  async function insideAlone(warp2, opened2, at) {
    const inner = tries.filter((x) => x.hops.length === 2 && x.hops[0].kind === "warp" && x.state !== "ok" && x.readyMs === void 0);
    if (!inner.length) return;
    for (const x of inner) Object.assign(x, { state: "waiting", error: void 0 });
    extra = Date.now() + INSIDE_LATER_MS;
    const t = { opened: { ...opened2, stop: async () => void 0 }, at, users: 1 };
    const one = async (x) => {
      if (late()) return;
      const up = await tryOnce(x, { x: warp2, t });
      if (up) await release(up);
    };
    const firefox = inner.filter((x) => usesFirefox(x));
    await Promise.all([...inner.filter((x) => !usesFirefox(x)).map((x) => withSlot(() => one(x))), (async () => {
      for (const x of firefox) await one(x);
    })()]);
    for (const x of inner) if (x.state === "waiting") x.state = "skipped";
    extra = 0;
    show();
  }
  async function reopens(hops) {
    const until = Date.now() + ALONE_MS;
    const opened2 = [];
    try {
      for (const [i, hop] of hops.entries()) {
        opened2.push(await host.open(hop, { through: opened2[i - 1]?.port, inside: i ? hops[i - 1].kind : void 0, patient: true, cancelled: () => stopped() || Date.now() > until }));
      }
      const { port } = opened2[opened2.length - 1];
      const [held, sites] = await Promise.all([watchTunnel(port, Date.now() + CONFIRM_HOLD_MS, 600, stopped), checkSites(port)]);
      return !held.cut && sites.some((c) => c.state === "ok");
    } catch {
      return false;
    } finally {
      for (const o of opened2.reverse()) await o.stop();
    }
  }
}
async function gaveUp(when) {
  while (!when()) await new Promise((r) => setTimeout(r, 200));
}

// src/main/ways.ts
var import_node_child_process7 = require("node:child_process");
var import_node_fs6 = require("node:fs");
var import_node_path3 = require("node:path");
var LANTERN_READY_MS = 12e4;
function isAutoFree(s) {
  return s.protocol === "autofree";
}
function isEmergency(s) {
  return s.protocol === "emergency";
}
function isWay(s) {
  return !!s.way;
}
var SignInError = class extends Error {
};
var FREE_READY_MS = 75e3;
var TOR_READY_MS = 15e4;
var TOR_INSIDE_MS = 9e4;
var TOR_STARTS = { direct: 0, bridges: 2e3, snowflake: 1e4, meek: 25e3 };
var TOR_LAST_ALONE_MS = 12e3;
var TOR_BRIDGES_WANTED = 5;
var BRIDGES_FRESH_MS = 24 * 36e5;
var BRIDGES_URL = "https://bridges.torproject.org/moat/circumvention/settings";
function bridgeLines(text) {
  return [
    ...new Set(
      text.split(/\r?\n/).map((l) => l.trim().replace(/^Bridge\s+/i, "")).filter((l) => /^(obfs4|webtunnel|snowflake|meek_lite) (\d{1,3}(\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}( [\x21-\x7e]+)+$/.test(l))
    )
  ];
}
var torPath = (p) => `"${p.replace(/\\/g, "/").replace(/"/g, "")}"`;
function torrc(o) {
  return [
    `SocksPort 127.0.0.1:${o.port}`,
    `DataDirectory ${torPath(o.data)}`,
    `GeoIPFile ${torPath(o.geoip)}`,
    "ClientOnly 1",
    "AvoidDiskWrites 1",
    `__OwningControllerProcess ${process.pid}`,
    "Log notice stdout",
    ...o.country && /^[a-z]{2}$/i.test(o.country) ? [`ExitNodes {${o.country.toLowerCase()}}`, "StrictNodes 1"] : [],
    // Tunnels that carry it may let only the web's ports out.
    ...o.through ? [`Socks5Proxy 127.0.0.1:${o.through}`, "ReachableAddresses *:443,*:80,*:8443,*:8080"] : [],
    ...o.bridges?.length ? ["UseBridges 1", "ClientTransportPlugin obfs4,webtunnel,meek_lite,snowflake exec lyrebird.exe", ...o.bridges.map((b) => `Bridge ${b}`)] : [],
    ""
  ].join("\n");
}
var FreeWays = class {
  constructor(exe, torExe, lanternExe, dataDir, log, track, kill) {
    this.exe = exe;
    this.torExe = torExe;
    this.lanternExe = lanternExe;
    this.dataDir = dataDir;
    this.log = log;
    this.track = track;
    this.kill = kill;
  }
  installed(kind) {
    const exe = kind === "tor" ? this.torExe : kind === "lantern" ? this.lanternExe : this.exe;
    return !!exe && (0, import_node_fs6.existsSync)(exe);
  }
  /** Starts a program of a way and hands over its lines, whichever stream they come on. */
  run(exe, args, onLine, cwd) {
    const child = (0, import_node_child_process7.spawn)(exe, args, { windowsHide: true, cwd });
    this.track(child);
    for (const stream of [child.stdout, child.stderr]) {
      let rest = "";
      stream?.setEncoding("utf8");
      stream?.on("data", (chunk) => {
        const lines = (rest + chunk).split(/\r?\n/);
        rest = lines.pop() ?? "";
        for (const l of lines) if (l.trim()) onLine(l.trim());
      });
    }
    child.stdin?.on("error", () => void 0);
    child.on("error", (e) => this.log(`${exe}: ${e.message}`, "error"));
    return child;
  }
  runFree(args, tag, onEvent) {
    if (!this.exe || !(0, import_node_fs6.existsSync)(this.exe)) throw new Error("bridge-free.exe is missing; reinstall Bridge");
    return this.run(this.exe, args, (line) => {
      let e;
      try {
        e = JSON.parse(line);
      } catch {
        return this.log(`[${tag}] ${line}`);
      }
      if (e.type === "log") this.log(`[${tag}] ${e.text}`, e.warn ? "warn" : "info");
      onEvent(e);
    });
  }
  // ---------- Opera, VeePN, 1VPN and VPN Gate ----------
  places = {};
  onPlaces;
  /** The locations a network offered last; empty until it has been asked once. */
  knownPlaces(kind) {
    if (!this.places[kind]) {
      try {
        this.places[kind] = JSON.parse((0, import_node_fs6.readFileSync)((0, import_node_path3.join)(this.dataDir, `${kind}.json`), "utf8")).places ?? [];
      } catch {
        return [];
      }
    }
    return this.places[kind] ?? [];
  }
  /** Asks a network for its locations, when none are known yet. */
  async findPlaces(kind) {
    const known = this.knownPlaces(kind);
    if (known.length || !this.installed(kind)) return known;
    if (kind === "lantern") {
      await new Promise((resolve) => {
        this.forgetBrokenLanternServers((0, import_node_path3.join)(this.dataDir, "lantern"));
        const child = this.run(this.lanternExe, ["--list", "--data", (0, import_node_path3.join)(this.dataDir, "lantern"), "--timeout", "90s"], (line) => this.lanternLine(line));
        child.once("close", () => resolve());
      });
      return this.places.lantern ?? [];
    }
    await new Promise((resolve) => {
      const child = this.runFree([kind, "--locations", "--dir", this.dataDir], kind, (e) => e.type === "locations" && (this.places[kind] = e.locations));
      child.once("close", () => resolve());
    });
    return this.places[kind] ?? [];
  }
  async openNetwork(kind, location, o) {
    try {
      return await this.startNetwork(kind, location, o, void 0, !!o.through || !this.installed("tor"));
    } catch (e) {
      if (!(e instanceof SignInError) || o.through || o.cancelled() || !this.installed("tor")) throw e;
      this.log(`${WAY_NAMES[kind]}: signing in from this network gives no server (${e.message}), so Bridge signs in through Tor`, "warn");
      o.progress?.(`Signing in to ${WAY_NAMES[kind]} through Tor`);
      const tor = await this.openTor(void 0, { ...o, progress: void 0, apart: `sign-in-${kind}` }).catch((why) => {
        if (o.cancelled()) throw why;
        this.log(`${WAY_NAMES[kind]}: Tor didn't open either (${why.message}), so Bridge goes on asking from here`, "warn");
      });
      if (!tor) return await this.startNetwork(kind, location, o, void 0, true);
      try {
        return await this.startNetwork(kind, location, o, tor.port, true);
      } finally {
        await tor.stop();
      }
    }
  }
  async startNetwork(kind, location, o, signInThrough, patient = false) {
    (0, import_node_fs6.mkdirSync)(this.dataDir, { recursive: true });
    const port = await freePort();
    const args = [kind, "--bind", `127.0.0.1:${port}`, "--dir", this.dataDir];
    if (location) args.push("--region", location);
    if (o.through) args.push("--upstream", `127.0.0.1:${o.through}`);
    if (patient) args.push("--patient");
    if (signInThrough) args.push("--api-proxy", `127.0.0.1:${signInThrough}`);
    let ready = false;
    let failure;
    const child = this.runFree(args, kind, (e) => {
      if (e.type === "locations" && e.locations) {
        this.places[kind] = e.locations;
        this.onPlaces?.();
      }
      if (e.type === "ready") ready = true;
      if (e.type === "error") failure = e.signIn ? new SignInError(e.text) : new Error(e.text);
    });
    const opened2 = { port, child, stop: () => this.kill(child) };
    const deadline = Date.now() + FREE_READY_MS;
    while (!ready) {
      if (o.cancelled() || Date.now() > deadline || child.exitCode !== null) {
        await this.kill(child);
        throw failure ?? new Error(o.cancelled() ? "Cancelled" : `${WAY_NAMES[kind]} did not connect within ${FREE_READY_MS / 1e3} s`);
      }
      await new Promise((r) => setTimeout(r, 150));
    }
    return opened2;
  }
  // ---------- Tor ----------
  get torDir() {
    return (0, import_node_path3.join)(this.dataDir, "tor");
  }
  torState() {
    try {
      return JSON.parse((0, import_node_fs6.readFileSync)((0, import_node_path3.join)(this.torDir, "state.json"), "utf8"));
    } catch {
      return {};
    }
  }
  saveTorState(change) {
    (0, import_node_fs6.mkdirSync)(this.torDir, { recursive: true });
    (0, import_node_fs6.writeFileSync)((0, import_node_path3.join)(this.torDir, "state.json"), JSON.stringify({ ...this.torState(), ...change }));
  }
  /** The user's own bridges, one per line. */
  get ownBridges() {
    try {
      return bridgeLines((0, import_node_fs6.readFileSync)((0, import_node_path3.join)(this.torDir, "own-bridges.txt"), "utf8"));
    } catch {
      return [];
    }
  }
  setOwnBridges(text) {
    const lines = bridgeLines(text);
    (0, import_node_fs6.mkdirSync)(this.torDir, { recursive: true });
    (0, import_node_fs6.writeFileSync)((0, import_node_path3.join)(this.torDir, "own-bridges.txt"), lines.join("\n"));
    this.saveTorState({ answered: void 0, last: lines.length ? "bridges" : void 0 });
    return lines;
  }
  /** The ones the Tor Project suggested, to take along; and taking them in from a kit (see kit.ts). */
  get suggestedBridges() {
    return this.torState().fetched ?? [];
  }
  addSuggestedBridges(lines) {
    this.saveTorState({ fetched: [.../* @__PURE__ */ new Set([...this.suggestedBridges, ...lines])].slice(0, 200), answered: void 0 });
  }
  /** How many answered the last test. */
  get bridgesAnswered() {
    return this.torState().answered?.length ?? 0;
  }
  /** The bridges the Tor Project ships with its programs. */
  shipped(kind) {
    try {
      const config = JSON.parse((0, import_node_fs6.readFileSync)((0, import_node_path3.join)((0, import_node_path3.dirname)(this.torExe), "pt_config.json"), "utf8"));
      return bridgeLines((config.bridges?.[kind] ?? []).join("\n"));
    } catch {
      return [];
    }
  }
  /** Asks the Tor Project which bridges it suggests for Iran, at most once a day. `ask` is a fetch that may go through a tunnel. */
  async refreshBridges(ask = (u, i) => fetch(u, i)) {
    if (Date.now() - (this.torState().fetchedAt ?? 0) < BRIDGES_FRESH_MS) return;
    try {
      const res = await ask(BRIDGES_URL, {
        method: "POST",
        headers: { "Content-Type": "application/vnd.api+json" },
        body: JSON.stringify({ country: "ir", transports: ["obfs4", "webtunnel", "snowflake"] }),
        signal: AbortSignal.timeout(8e3)
      });
      const j = await res.json();
      const lines = bridgeLines((j.settings ?? []).flatMap((s) => s.bridges?.bridge_strings ?? []).join("\n"));
      if (!lines.length) return;
      this.log(`Tor: the Tor Project suggested ${lines.length} bridge(s) for Iran`);
      this.saveTorState({ fetched: lines, fetchedAt: Date.now() });
    } catch {
    }
  }
  testingBridges;
  /**
   * Tests the user's own bridges (or, without any, the suggested and shipped ones) with each bridge's real
   * handshake and returns the ones that answered, fastest first.
   */
  testBridges() {
    this.testingBridges ??= this.runBridgeTest().finally(() => this.testingBridges = void 0);
    return this.testingBridges;
  }
  async runBridgeTest() {
    if (!this.installed("tor")) throw new Error("Tor (tor.exe) is missing; reinstall Bridge");
    const own = this.ownBridges;
    if (!own.length) await this.refreshBridges();
    const lines = (own.length ? own : [...this.torState().fetched ?? [], ...this.shipped("obfs4")]).filter((l) => /^(obfs4|webtunnel) /.test(l));
    if (!lines.length) return [];
    (0, import_node_fs6.mkdirSync)(this.torDir, { recursive: true });
    const file = (0, import_node_path3.join)(this.torDir, "to-test.txt");
    (0, import_node_fs6.writeFileSync)(file, lines.join("\n"));
    const found = [];
    await new Promise((resolve) => {
      const child = this.runFree(["bridges", "--lyrebird", (0, import_node_path3.join)((0, import_node_path3.dirname)(this.torExe), "lyrebird.exe"), "--file", file, "--dir", this.torDir, "--want", String(TOR_BRIDGES_WANTED)], "tor", (e) => e.type === "bridge" && e.text && found.push({ line: e.text, ms: e.ms ?? 0 }));
      child.once("close", () => resolve());
    });
    this.saveTorState({ answered: found.map((f) => f.line) });
    return found;
  }
  async linesFor(way) {
    const own = this.ownBridges;
    const fetched = this.torState().fetched ?? [];
    if (way === "snowflake") return [...own, ...fetched, ...this.shipped("snowflake")].filter((l) => l.startsWith("snowflake ")).slice(0, 2);
    if (way === "meek") return [...own, ...this.shipped("meek")].filter((l) => l.startsWith("meek_lite ")).slice(0, 1);
    return (await this.testBridges()).slice(0, TOR_BRIDGES_WANTED).map((b) => b.line);
  }
  /**
   * Opens Tor. Straight to it, over bridges and over snowflake are tried side by side, starting with what
   * worked last; the first that really carries traffic stays. Inside another tunnel it goes straight.
   */
  // ---------- Lantern ----------
  /**
   * Lantern's own core, unchanged apart from running as a local proxy: it fetches Lantern's servers
   * (through its own ways past filtering) and picks one itself. It dials them only on this computer's
   * own line, so it is never opened inside another tunnel.
   */
  /** Lantern's countries, as its helper reports them; saved for the next start, as with the other networks. */
  lanternLine(line) {
    const found = line.match(/^BRIDGE-LANTERN PLACES (.+)$/);
    if (!found) return false;
    try {
      const places = JSON.parse(found[1]);
      if (places.length) {
        this.places.lantern = places;
        (0, import_node_fs6.writeFileSync)((0, import_node_path3.join)(this.dataDir, "lantern.json"), JSON.stringify({ places }));
        this.onPlaces?.();
      }
    } catch {
    }
    return true;
  }
  /**
   * Test 0.9.13 saved Lantern's servers pointing at a relay of its own ("bridge-upstream"), which this
   * version doesn't have, so Lantern would never connect again. Such a list is dropped; Lantern fetches
   * a fresh one. Its settings and device id stay.
   */
  forgetBrokenLanternServers(data) {
    for (const name of ["servers.json", "servers-detours.json", "debug-box-options.json"]) {
      const file = (0, import_node_path3.join)(data, name);
      try {
        if ((0, import_node_fs6.existsSync)(file) && (0, import_node_fs6.readFileSync)(file, "utf8").includes("bridge-upstream")) {
          (0, import_node_fs6.rmSync)(file, { force: true });
          this.log(`Lantern: dropped its saved ${name} from test 0.9.13; it fetches a fresh one`, "warn");
        }
      } catch {
      }
    }
  }
  async openLantern(location, o) {
    if (!this.installed("lantern")) throw new Error("Lantern (bridge-lantern.exe) is missing; reinstall Bridge");
    if (o.through) throw new Error("Lantern can only use your own internet, not another tunnel");
    const port = await freePort();
    const data = (0, import_node_path3.join)(this.dataDir, "lantern");
    (0, import_node_fs6.mkdirSync)(data, { recursive: true });
    (0, import_node_fs6.mkdirSync)(this.dataDir, { recursive: true });
    this.forgetBrokenLanternServers(data);
    this.log(`Lantern: connecting${location ? `, leaving from ${location}` : ""}`);
    o.progress?.("Connecting to Lantern");
    let ready = false;
    let problem = "";
    const child = this.run(this.lanternExe, ["--port", String(port), "--data", data, "--timeout", `${LANTERN_READY_MS / 1e3}s`, ...location ? ["--country", location] : []], (line) => {
      if (this.lanternLine(line)) return;
      const cap = line.match(/^BRIDGE-LANTERN CAP (.+)$/);
      if (cap) {
        try {
          const c = JSON.parse(cap[1]);
          const mb = (b) => Math.round(Number(b ?? 0) / 1e6);
          if (c.enabled && c.usage) this.log(`Lantern: ${mb(c.usage.bytesUsed)} of ${mb(c.usage.bytesAllotted)} MB used; the free allowance renews ${c.usage.allotmentEndTime ?? "later"}`);
        } catch {
        }
        return;
      }
      if (line.startsWith("BRIDGE-LANTERN READY")) {
        ready = true;
        return this.log(`Lantern: connected (local proxy ${port})`);
      }
      if (/could not|error|failed/i.test(line)) problem = line;
      if (/could not|level=(WARN|ERROR)/.test(line)) this.log(`[lantern] ${line.slice(0, 300)}`, /could not|ERROR/.test(line) ? "error" : "warn");
    });
    const deadline = Date.now() + LANTERN_READY_MS + 1e4;
    while (Date.now() < deadline && !o.cancelled() && child.exitCode === null) {
      if (ready && await quickPing(port, 1e4) !== void 0) return { port, child, stop: () => this.kill(child) };
      await new Promise((r) => setTimeout(r, 250));
    }
    const ended = child.exitCode !== null;
    await this.kill(child);
    if (o.cancelled()) throw new Error("Cancelled");
    throw new Error(ended ? `Lantern stopped${problem ? ` (${problem.slice(0, 160)})` : ""}` : ready ? "Lantern connected, but nothing passed through it" : `Lantern did not connect within ${LANTERN_READY_MS / 1e3} s`);
  }
  // ---------- Tor ----------
  async openTor(country, o) {
    if (!this.installed("tor")) throw new Error("Tor (tor.exe) is missing; reinstall Bridge");
    if (o.through) return this.startTor("direct", country, o, TOR_INSIDE_MS);
    const last = this.torState().last;
    let won = false;
    const ended = () => won || o.cancelled();
    const deadline = Date.now() + TOR_READY_MS;
    let failed = 0;
    const ways = Object.keys(TOR_STARTS);
    const tries = ways.map(async (way) => {
      const begin = Date.now() + (last === void 0 ? TOR_STARTS[way] : way === last ? 0 : TOR_LAST_ALONE_MS + TOR_STARTS[way]);
      while (Date.now() < begin && !ended() && failed === 0) await new Promise((r) => setTimeout(r, 200));
      if (ended()) throw new Error("not needed");
      try {
        const opened2 = await this.startTor(way, country, { ...o, cancelled: ended }, deadline - Date.now());
        if (won) {
          await opened2.stop();
          throw new Error("not needed");
        }
        won = true;
        this.saveTorState({ last: way });
        return opened2;
      } catch (e) {
        failed++;
        throw e;
      }
    });
    return Promise.any(tries).catch((e) => {
      if (o.cancelled()) throw new Error("Cancelled");
      throw new Error(`Tor could not connect on this network (${e.errors.map((x, i) => `${ways[i]}: ${x instanceof Error ? x.message : x}`).join("; ")})`);
    });
  }
  async startTor(way, country, o, timeoutMs) {
    const bridges = way === "direct" ? void 0 : await this.linesFor(way);
    if (o.cancelled()) throw new Error("Cancelled");
    if (bridges && !bridges.length) throw new Error("no bridge answered");
    const port = await freePort();
    const data = (0, import_node_path3.join)(this.torDir, ...o.apart ? [o.apart] : [], o.through ? `inside-${o.inside ?? "tunnel"}` : way);
    (0, import_node_fs6.mkdirSync)(data, { recursive: true });
    const file = (0, import_node_path3.join)(data, "bridge.torrc");
    (0, import_node_fs6.writeFileSync)(file, torrc({ port, data, geoip: (0, import_node_path3.join)((0, import_node_path3.dirname)(this.torExe), "geoip"), country, through: o.through, bridges }));
    const name = way === "direct" ? o.through ? "inside the tunnel" : "straight" : way === "bridges" ? `over ${bridges.length} bridge(s)` : `over ${way}`;
    this.log(`Tor: connecting ${name}${country ? `, leaving from ${country.toUpperCase()}` : ""}`);
    let percent = 0;
    let problem = "";
    const child = this.run(
      this.torExe,
      ["-f", file, "--defaults-torrc", "none-here", "--ignore-missing-torrc"],
      (line) => {
        const text = line.replace(/^\w{3} \d+ [\d:.]+ /, "");
        const at = text.match(/Bootstrapped (\d+)%/);
        if (at) {
          percent = Number(at[1]);
          o.progress?.(`Connecting to Tor ({n}%)`.replace("{n}", String(percent)));
          if (percent % 25 === 0 || percent === 15) this.log(`[tor ${way}] ${text.replace(/^\[\w+\] /, "")}`);
        } else if (/^\[(err|warn)\]/.test(text) && !text.includes("is relative and will resolve")) {
          problem = text.replace(/^\[\w+\] /, "");
          this.log(`[tor ${way}] ${problem}`, /^\[err/.test(text) ? "error" : "warn");
        }
      },
      (0, import_node_path3.dirname)(this.torExe)
    );
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline && !o.cancelled() && child.exitCode === null) {
      if (percent === 100 && await quickPing(port, 1e4) !== void 0) return { port, child, via: way === "direct" ? void 0 : way, stop: () => this.kill(child) };
      await new Promise((r) => setTimeout(r, 250));
    }
    const ended = child.exitCode !== null;
    await this.kill(child);
    if (o.cancelled()) throw new Error("Cancelled");
    throw new Error(ended ? `stopped${problem ? ` (${problem.slice(0, 160)})` : ""}` : `stuck at ${percent}%`);
  }
};

// src/main/ownways.ts
var import_node_dgram4 = require("node:dgram");
var import_node_child_process8 = require("node:child_process");
var import_node_crypto5 = require("node:crypto");
var import_node_dns2 = require("node:dns");
var import_node_fs7 = require("node:fs");
var import_node_net9 = require("node:net");
var import_node_path4 = require("node:path");
var PSIPHON_ENTRY_KEY = "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=";
var DNS_READY_MS = 9e4;
var GOOGLE_READY_MS = 4e4;
var GOOGLE_CA = "MasterHttpRelayVPN";
var RESOLVERS = [
  "178.22.122.100",
  "185.51.200.2",
  "78.157.42.100",
  "78.157.42.101",
  "10.202.10.10",
  "10.202.10.11",
  "10.202.10.202",
  "10.202.10.102",
  "185.55.226.26",
  "185.55.225.25",
  "85.15.1.14",
  "85.15.1.15",
  "5.202.100.100",
  "5.202.100.101",
  "217.218.127.127",
  "217.218.155.155",
  "8.8.8.8",
  "1.1.1.1",
  "9.9.9.9"
];
var isIpv4 = (s) => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split(".").every((n) => Number(n) < 256);
var isDomain = (s) => s.length <= 120 && /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(s);
function friendFrom(text) {
  const isId = (s) => typeof s === "string" && /^[A-Za-z0-9+/]{43}$/.test(s);
  const t = text.trim();
  if (isId(t)) return { id: t };
  const token = t.match(/\/pair\/([A-Za-z0-9_-]+)/)?.[1] ?? t.match(/^psiphon:\/\/pair\/?\?.*?\b(?:data|token)=([A-Za-z0-9_-]+)/)?.[1];
  if (!token) return void 0;
  try {
    const { data } = JSON.parse(Buffer.from(token, "base64url").toString("utf8"));
    if (!isId(data?.id)) return void 0;
    const name = typeof data?.name === "string" ? data.name.replace(/[\x00-\x1f<>]/g, "").trim().slice(0, 40) : "";
    return { id: data.id, name: name || void 0 };
  } catch {
    return void 0;
  }
}
var DNS_LINK = "bridge://dns/";
function dnsLink(d) {
  return DNS_LINK + Buffer.from(JSON.stringify({ d: d.domain, k: d.key })).toString("base64url");
}
function dnsFrom(text) {
  let domain;
  let key;
  if (typeof text === "string") {
    const token = text.trim().match(/^bridge:\/\/dns\/([A-Za-z0-9_-]+)$/)?.[1];
    if (!token) throw new Error("This isn't a DNS tunnel link");
    try {
      ;
      ({ d: domain, k: key } = JSON.parse(Buffer.from(token, "base64url").toString("utf8")));
    } catch {
      throw new Error("This isn't a DNS tunnel link");
    }
  } else ({ domain, key } = text ?? {});
  const d = String(domain ?? "").trim().toLowerCase().replace(/\.$/, "");
  const k = String(key ?? "").trim();
  if (!isDomain(d)) throw new Error("The tunnel name has to be a domain, such as t.example.com");
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(k)) throw new Error("The key isn't right; copy it again from the server");
  return { domain: d, key: k };
}
function scriptIds(text) {
  return [...new Set(text.match(/AKfyc[A-Za-z0-9_-]{20,200}/g) ?? [])].slice(0, 10);
}
function question(name, id) {
  const head = Buffer.alloc(12);
  head.writeUInt16BE(id, 0);
  head.writeUInt16BE(256, 2);
  head.writeUInt16BE(1, 4);
  const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, "ascii")]));
  return Buffer.concat([head, ...labels, Buffer.from([0, 0, 16, 0, 1])]);
}
function asksThrough(resolver, domain, ms, port = 53) {
  return new Promise((resolve) => {
    const id = (0, import_node_crypto5.randomBytes)(2).readUInt16BE(0);
    const socket = (0, import_node_dgram4.createSocket)("udp4");
    const began = Date.now();
    const end = (took) => {
      clearTimeout(timer);
      clearTimeout(again);
      try {
        socket.close();
      } catch {
      }
      resolve(took);
    };
    const timer = setTimeout(end, ms);
    const ask = () => socket.send(question(`${(0, import_node_crypto5.randomBytes)(6).toString("hex")}.${domain}`, id), port, resolver, (e) => e && end());
    const again = setTimeout(ask, ms / 2);
    socket.on("error", () => end());
    socket.on("message", (m) => {
      if (m.length < 12 || m.readUInt16BE(0) !== id || !(m[2] & 128)) return;
      end((m[3] & 15) === 0 ? Date.now() - began : void 0);
    });
    ask();
  });
}
var WebOnlyPort = class {
  server;
  sockets = /* @__PURE__ */ new Set();
  port = 0;
  async open(target) {
    this.server = (0, import_node_net9.createServer)((from) => {
      this.keep(from);
      from.setNoDelay(true);
      let got = Buffer.alloc(0);
      let step = "hello";
      let request2 = Buffer.alloc(0);
      let web = 0;
      const timer = setTimeout(() => from.destroy(), 3e4);
      from.once("close", () => clearTimeout(timer));
      const refuse = (code) => from.end(Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0]));
      const read = (d) => {
        got = Buffer.concat([got, d]);
        if (step === "hello") {
          if (got.length < 2 || got.length < 2 + got[1]) return;
          if (got[0] !== 5) return void from.destroy();
          got = got.subarray(2 + got[1]);
          step = "request";
          from.write(Buffer.from([5, 0]));
        }
        if (step === "request") {
          if (got.length < 5) return;
          const length = got[3] === 1 ? 10 : got[3] === 4 ? 22 : got[3] === 3 ? 7 + got[4] : 0;
          if (!length) return refuse(8);
          if (got.length < length) return;
          request2 = Buffer.from(got.subarray(0, length));
          got = got.subarray(length);
          web = request2.readUInt16BE(length - 2);
          if (request2[1] !== 1) return refuse(7);
          if (web !== 443 && web !== 80) return refuse(2);
          step = "first";
          from.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
        }
        if (step === "first" && got.length >= 3) {
          const fits2 = web === 443 ? got[0] === 22 && got[1] === 3 : /^[A-Z]{3}/.test(got.toString("latin1", 0, 3));
          if (!fits2) return void from.destroy();
          clearTimeout(timer);
          from.off("data", read);
          from.pause();
          this.relay(from, target, request2, got);
        }
      };
      from.on("data", read);
      from.on("error", () => from.destroy());
    });
    await new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(0, "127.0.0.1", resolve);
    });
    this.port = this.server.address().port;
    return this.port;
  }
  keep(s) {
    this.sockets.add(s);
    s.once("close", () => this.sockets.delete(s));
  }
  relay(from, target, request2, first) {
    const to = (0, import_node_net9.connect)({ host: "127.0.0.1", port: target }, () => to.write(Buffer.from([5, 1, 0])));
    this.keep(to);
    to.setNoDelay(true);
    to.on("error", () => from.destroy());
    to.on("close", () => from.destroy());
    from.on("close", () => to.destroy());
    let got = Buffer.alloc(0);
    let greeted = false;
    const read = (d) => {
      got = Buffer.concat([got, d]);
      if (!greeted) {
        if (got.length < 2) return;
        got = got.subarray(2);
        greeted = true;
        to.write(request2);
      }
      if (got.length < 10) return;
      if (got[1] !== 0) return void from.destroy();
      const length = got[3] === 1 ? 10 : got[3] === 4 ? 22 : 7 + got[4];
      if (got.length < length) return;
      to.off("data", read);
      if (got.length > length) from.write(got.subarray(length));
      to.write(first);
      from.pipe(to);
      to.pipe(from);
    };
    to.on("data", read);
  }
  close() {
    this.server?.close();
    for (const s of this.sockets) s.destroy();
  }
};
var OwnWays = class {
  constructor(dir, dataDir, free, log, kill) {
    this.dir = dir;
    this.dataDir = dataDir;
    this.free = free;
    this.log = log;
    this.kill = kill;
  }
  get dnsExe() {
    return this.dir && (0, import_node_path4.join)(this.dir, "masterdnsvpn.exe");
  }
  get googleExe() {
    return this.dir && (0, import_node_path4.join)(this.dir, "mhrv-rs.exe");
  }
  get file() {
    return (0, import_node_path4.join)(this.dataDir, "own-ways.json");
  }
  read() {
    try {
      return JSON.parse((0, import_node_fs7.readFileSync)(this.file, "utf8"));
    } catch {
      return {};
    }
  }
  save(change) {
    (0, import_node_fs7.mkdirSync)(this.dataDir, { recursive: true });
    (0, import_node_fs7.writeFileSync)(this.file, JSON.stringify({ ...this.read(), ...change }));
  }
  /** The ways that are set up and can be opened now. */
  ready() {
    const s = this.read();
    return [...s.friend ? ["friend"] : [], ...s.google?.ids.length && this.googleCa() ? ["google"] : [], ...s.dns ? ["dns"] : []];
  }
  info() {
    const { friend, google, dns: dns2 } = this.read();
    return {
      friend: friend && { name: friend.name },
      google: google?.ids.length ? { scripts: google.ids.length, trusted: !!this.googleCa() && this.caTrusted } : void 0,
      dns: dns2 && { domain: dns2.domain, link: dnsLink(dns2), resolvers: dns2.resolvers?.length }
    };
  }
  setFriend(text) {
    const friend = friendFrom(text);
    if (!friend) throw new Error("This isn't a pairing link from Conduit");
    this.save({ friend });
  }
  setDns(d) {
    this.save({ dns: dnsFrom(d) });
  }
  remove(kind) {
    const s = this.read();
    delete s[kind];
    (0, import_node_fs7.mkdirSync)(this.dataDir, { recursive: true });
    (0, import_node_fs7.writeFileSync)(this.file, JSON.stringify(s));
  }
  /** What a kit for the user's own other computer holds, and taking it in again (see kit.ts). */
  export() {
    const { friend, google, dns: dns2 } = this.read();
    return { friend, google, dns: dns2 && { domain: dns2.domain, key: dns2.key } };
  }
  import(raw) {
    const s = raw && typeof raw === "object" ? raw : {};
    const got = [];
    const friend = friendFrom(String(s.friend?.id ?? ""));
    if (friend) {
      this.save({ friend: { ...friend, name: typeof s.friend?.name === "string" ? s.friend.name.slice(0, 40) : void 0 } });
      got.push("friend");
    }
    const ids = scriptIds(Array.isArray(s.google?.ids) ? s.google.ids.join(" ") : "");
    if (ids.length && /^[A-Za-z0-9_-]{16,64}$/.test(String(s.google?.key))) {
      this.save({ google: { ids, key: String(s.google.key) } });
      got.push("google");
    }
    if (s.dns) {
      try {
        this.save({ dns: dnsFrom(s.dns) });
        got.push("dns");
      } catch {
      }
    }
    return got;
  }
  // ---------- Psiphon through a friend ----------
  /** The settings that make Psiphon go only through this friend, as a file for aether's --psiphon-config. */
  friendConfig() {
    const { friend } = this.read();
    if (!friend) throw new Error("Set up Psiphon through a friend first, on the Servers page");
    const file = (0, import_node_path4.join)(this.dataDir, "friend.json");
    (0, import_node_fs7.writeFileSync)(
      file,
      JSON.stringify({
        InproxyClientPersonalCompartmentID: friend.id,
        LimitTunnelProtocols: [],
        InproxyTunnelProtocolPreferProbability: 1,
        InproxyTunnelProtocolSelectionProbability: 1,
        ServerEntrySignaturePublicKey: PSIPHON_ENTRY_KEY
      })
    );
    return file;
  }
  // ---------- Google ----------
  /** The script to paste at script.google.com, with a key of its own that only this Bridge knows. */
  googleScript() {
    const key = this.read().google?.key ?? (0, import_node_crypto5.randomBytes)(24).toString("base64url");
    this.save({ google: { ids: this.read().google?.ids ?? [], key } });
    const code = (0, import_node_fs7.readFileSync)((0, import_node_path4.join)(this.dir ?? "", "Code.gs"), "utf8");
    const mine = code.replace('const AUTH_KEY = "CHANGE_ME_TO_A_STRONG_SECRET";', `const AUTH_KEY = "${key}";`);
    if (mine === code) throw new Error("The script in this version of Bridge is damaged; reinstall Bridge");
    return mine;
  }
  setGoogle(text) {
    const ids = scriptIds(text);
    if (!ids.length) throw new Error("This isn't the address Google shows after Deploy");
    const key = this.read().google?.key;
    if (!key) throw new Error("Copy the script first: it holds a key that Bridge needs");
    this.save({ google: { ids, key } });
    return { scripts: ids.length, trusted: !!this.googleCa() && this.caTrusted };
  }
  googleCa() {
    const file = (0, import_node_path4.join)(process.env.APPDATA ?? "", "mhrv-rs", "config", "ca", "ca.crt");
    try {
      return (0, import_node_fs7.readFileSync)(file, "utf8");
    } catch {
      return void 0;
    }
  }
  caTrusted = false;
  /** Asks Windows whether it trusts the relay's certificate. Changes nothing. */
  async checkCert() {
    this.caTrusted = await new Promise((resolve) => (0, import_node_child_process8.execFile)("certutil", ["-user", "-verifystore", "Root", GOOGLE_CA], { windowsHide: true, timeout: 1e4 }, (e) => resolve(!e)));
    return this.caTrusted;
  }
  /** Windows asks the user itself before it trusts a new certificate. Only on the user's own click. */
  async setCert(install) {
    const exe = this.googleExe;
    if (!exe || !(0, import_node_fs7.existsSync)(exe)) throw new Error("The Google relay (mhrv-rs.exe) is missing; reinstall Bridge");
    const text = await new Promise(
      (resolve) => (0, import_node_child_process8.execFile)(exe, ["-c", this.googleConfig(0, 0), install ? "--install-cert" : "--remove-cert"], { windowsHide: true, timeout: 12e4 }, (_, out, err) => resolve(`${out}${err}`))
    );
    const trusted2 = await this.checkCert();
    if (trusted2 !== install) {
      this.log(`[google] ${text.trim().split(/\r?\n/).slice(-3).join(" | ")}`, "warn");
      throw new Error(install ? "Windows didn't take the certificate" : "Windows still has the certificate; remove it again");
    }
    return trusted2;
  }
  googleConfig(port, socks) {
    const { google } = this.read();
    const list3 = (google?.ids ?? []).map((i) => JSON.stringify(i));
    (0, import_node_fs7.mkdirSync)(this.dataDir, { recursive: true });
    const file = (0, import_node_path4.join)(this.dataDir, "google.toml");
    (0, import_node_fs7.writeFileSync)(
      file,
      [
        "[relay]",
        'mode = "apps_script"',
        `script_id = ${list3.length > 1 ? `[${list3.join(", ")}]` : list3[0] ?? '""'}`,
        `auth_key = ${JSON.stringify(google?.key ?? "")}`,
        "[network]",
        'google_ip = "216.239.38.120"',
        'front_domain = "www.google.com"',
        'listen_host = "127.0.0.1"',
        `listen_port = ${port || 18085}`,
        `socks5_port = ${socks || 18086}`,
        "verify_ssl = true",
        "[network.hosts]",
        "[scan]",
        "[logging]",
        // One level lower it writes down every site that is opened.
        'log_level = "warn"',
        "[exit_node]",
        "enabled = false",
        ""
      ].join("\n")
    );
    return file;
  }
  async openGoogle(o) {
    const exe = this.googleExe;
    if (!exe || !(0, import_node_fs7.existsSync)(exe)) throw new Error("The Google relay (mhrv-rs.exe) is missing; reinstall Bridge");
    if (!this.read().google?.ids.length) throw new Error("Set up the Google relay first, on the Servers page");
    const inner = await freePort();
    let refused = 0;
    const child = this.free.run(exe, ["-c", this.googleConfig(await freePort(), inner), "--no-cert-check"], (l) => {
      if (/Relay failed.*(HTTP 40[134]|no json in)/.test(l)) {
        if (refused++) return;
        l = l.slice(0, 260);
      }
      this.log(`[google] ${l.replace(/\x1b\[[\d;]*m/g, "").replace(/^\[[^\]]*\]-?\[[^\]]*\]\s*/, "")}`);
    }, this.dataDir);
    const gate = new WebOnlyPort();
    const stop = async () => {
      gate.close();
      trustOn(gate.port, void 0);
      await this.kill(child);
    };
    try {
      const port = await gate.open(inner);
      await this.until(child, o, GOOGLE_READY_MS, "The Google relay", async () => {
        trustOn(port, this.googleCa());
        if (refused > 2) throw new Error("Google doesn't answer at this address. Deploy the script again with access for Anyone, and paste the new address.");
        return await quickPing(port, 12e3, "cloudflare") !== void 0;
      });
      return { port, child, stop };
    } catch (e) {
      await stop();
      throw e;
    }
  }
  // ---------- DNS ----------
  /**
   * Asks the known resolvers, this network's own first, whether they reach the tunnel's server. `near`: also
   * the neighbours of the ones inside Iran, which are often resolvers of the same provider.
   */
  async findDns(near = false, show, stopped = () => false) {
    const { dns: dns2 } = this.read();
    if (!dns2) throw new Error("Set up the DNS tunnel first");
    const own = (0, import_node_dns2.getServers)().filter(isIpv4);
    const known = [.../* @__PURE__ */ new Set([...own, ...own.map((ip) => ip.replace(/\d+$/, "1")), ...RESOLVERS])].filter((ip) => !ip.startsWith("127."));
    const around = near ? known.filter((ip) => !["8.8.8.8", "1.1.1.1", "9.9.9.9"].includes(ip)).flatMap((ip) => Array.from({ length: 254 }, (_, i) => ip.replace(/\d+$/, String(i + 1)))) : [];
    const list3 = [.../* @__PURE__ */ new Set([...known, ...around])];
    const found = [];
    const result = { tried: 0, total: list3.length, found: 0 };
    let next = 0;
    await Promise.all(
      Array.from({ length: 48 }, async () => {
        while (next < list3.length && !stopped()) {
          const ip = list3[next++];
          const ms = await asksThrough(ip, dns2.domain, 4e3);
          if (ms !== void 0) found.push({ ip, ms });
          result.tried++;
          result.found = found.length;
          if (result.tried % 10 === 0) show?.({ ...result });
        }
      })
    );
    found.sort((a, b) => a.ms - b.ms);
    if (found.length) this.save({ dns: { ...dns2, resolvers: found.slice(0, 40).map((f) => f.ip), foundAt: Date.now() } });
    this.log(`DNS tunnel: ${found.length} of ${result.tried} resolvers reach the server${found.length ? ` (${found.slice(0, 5).map((f) => `${f.ip} ${f.ms} ms`).join(", ")})` : ""}`);
    return result;
  }
  async openDns(o) {
    const exe = this.dnsExe;
    if (!exe || !(0, import_node_fs7.existsSync)(exe)) throw new Error("The DNS tunnel (masterdnsvpn.exe) is missing; reinstall Bridge");
    let { dns: dns2 } = this.read();
    if (!dns2) throw new Error("Set up the DNS tunnel first, on the Servers page");
    if (!dns2.resolvers?.length || Date.now() - (dns2.foundAt ?? 0) > 24 * 36e5) {
      o.progress?.("Looking for DNS servers that reach yours");
      await this.findDns(false, void 0, o.cancelled).catch(() => void 0);
      dns2 = this.read().dns ?? dns2;
    }
    const run = (0, import_node_path4.join)(this.dataDir, "dns");
    (0, import_node_fs7.mkdirSync)(run, { recursive: true });
    const port = await freePort();
    const set = { DOMAINS: `[${JSON.stringify(dns2.domain)}]`, ENCRYPTION_KEY: JSON.stringify(dns2.key), DATA_ENCRYPTION_METHOD: "5", LISTEN_IP: '"127.0.0.1"', LISTEN_PORT: String(port), LOCAL_DNS_ENABLED: "false", SOCKS5_AUTH: "false" };
    let config = (0, import_node_fs7.readFileSync)((0, import_node_path4.join)(this.dir, "masterdnsvpn.toml"), "utf8");
    for (const [key, value] of Object.entries(set)) {
      const line = new RegExp(`^${key}\\s*=.*$`, "m");
      if (!line.test(config)) throw new Error("The DNS tunnel's settings in this version of Bridge are damaged; reinstall Bridge");
      config = config.replace(line, () => `${key} = ${value}`);
    }
    (0, import_node_fs7.writeFileSync)((0, import_node_path4.join)(run, "client_config.toml"), config);
    const test = process.env.BRIDGE_TEST_DNS;
    (0, import_node_fs7.writeFileSync)((0, import_node_path4.join)(run, "client_resolvers.txt"), (test ? [test] : dns2.resolvers?.length ? dns2.resolvers : RESOLVERS).join("\n"));
    const child = this.free.run(exe, ["-config", "client_config.toml", "-resolvers", "client_resolvers.txt"], (l) => /\[(WARN|ERROR)|Accepted|Total valid|Session init|error/i.test(l) && this.log(`[dns] ${l.replace(/^[\d/]+ [\d:]+ \[[^\]]*\] /, "")}`), run);
    const stop = () => this.kill(child);
    try {
      await this.until(child, o, DNS_READY_MS, "The DNS tunnel", () => answers(port, 2e4, o.cancelled));
      return { port, child, stop };
    } catch (e) {
      if (!o.cancelled()) this.save({ dns: { domain: dns2.domain, key: dns2.key } });
      await stop();
      throw e;
    }
  }
  async until(child, o, ms, name, works) {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (o.cancelled()) throw new Error("Cancelled");
      if (child.exitCode !== null) throw new Error(`${name} could not start (see Logs)`);
      if (await works()) return;
      await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error(`${name} did not connect within ${ms / 1e3} s`);
  }
  open(kind, o) {
    return kind === "google" ? this.openGoogle(o) : this.openDns(o);
  }
};

// src/main/emergency.ts
var OK_REMEMBER_MS = 7 * 24 * 36e5;
var EMERGENCY_DEAD_MS = 10 * 6e4;
var KIND_ORDER = ["warp", "server", "friend", "psiphon", "opera", "veepn", "tor", "google", "dns", "vpngate"];
var SLOW_KINDS = ["tor", "google", "dns", "vpngate"];
var isSlowWay = (hops) => hops.some((h) => SLOW_KINDS.includes(h.kind));
function emergencyOrder(all, memory, now) {
  const rank = (c) => {
    const key = hopsKey(c.hops);
    if (now - (memory.dead[key] ?? 0) < EMERGENCY_DEAD_MS) return 2;
    return now - (memory.ok[key] ?? 0) < OK_REMEMBER_MS && !isSlowWay(c.hops) ? 0 : 1;
  };
  const kind = (c) => KIND_ORDER.indexOf(c.hops[c.hops.length - 1].kind);
  return all.map((c, i) => ({ c, i, rank: rank(c), at: memory.ok[hopsKey(c.hops)] ?? 0 })).sort((a, b) => a.rank - b.rank || (a.rank === 0 ? b.at - a.at : 0) || kind(a.c) - kind(b.c) || a.i - b.i).map((x) => x.c);
}
var pause = (ms, until) => new Promise((resolve) => {
  const end = Date.now() + ms;
  const tick = () => until() || Date.now() >= end ? resolve() : void setTimeout(tick, Math.min(100, Math.max(1, end - Date.now())));
  tick();
});
async function raceWays(all, o) {
  let won;
  const halt = () => !!won || o.cancelled();
  const running = /* @__PURE__ */ new Set();
  const attempts = [];
  for (const c of all) {
    if (halt()) break;
    running.add(c);
    o.onTry?.(c, [...running]);
    const attempt = (async () => {
      try {
        const opened2 = await o.open(c, halt);
        if (halt()) await opened2.stop().catch(() => void 0);
        else won = { way: c, opened: opened2 };
      } catch (e) {
        if (!halt()) o.onFail?.(c, e instanceof Error ? e.message : String(e));
      } finally {
        running.delete(c);
      }
    })();
    attempts.push(attempt);
    await Promise.race([attempt, pause(o.staggerMs, halt)]);
  }
  const left = Promise.all(attempts);
  await Promise.race([left, pause(Infinity, halt)]);
  if (!o.cancelled()) return won;
  await won?.opened.stop().catch(() => void 0);
  return void 0;
}

// src/main/steady.ts
var import_node_net10 = require("node:net");
var SwitchPort = class {
  server;
  sockets = /* @__PURE__ */ new Set();
  target = 0;
  port = 0;
  async open(target) {
    this.target = target;
    this.server = (0, import_node_net10.createServer)((from) => {
      if (!this.target) return void from.destroy();
      const to = (0, import_node_net10.connect)({ host: "127.0.0.1", port: this.target });
      for (const [a, b] of [[from, to], [to, from]]) {
        this.sockets.add(a);
        a.setNoDelay(true);
        a.on("error", () => b.destroy());
        a.on("close", () => {
          this.sockets.delete(a);
          b.destroy();
        });
      }
      from.pipe(to);
      to.pipe(from);
    });
    await new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(0, "127.0.0.1", resolve);
    });
    this.port = this.server.address().port;
    return this.port;
  }
  /** New connections go to `target`; the ones through the old tunnel are closed, so apps open them again at once. */
  switchTo(target) {
    this.target = target;
    for (const s of this.sockets) s.destroy();
  }
  close() {
    this.server?.close();
    this.server = void 0;
    this.target = 0;
    for (const s of this.sockets) s.destroy();
  }
};
var STEADY = {
  /** How long after connecting the spare is opened: connecting itself gets the line first. */
  spareAfterMs: 3e3,
  /** How often the spare is asked whether it still works. */
  spareCheckMs: 2e4,
  /** After a spare that didn't open, longer each time. */
  spareAgainMs: 5e3,
  spareAgainMaxMs: 2 * 6e4,
  /** Nothing heard through the tunnel for this long: it is asked itself. */
  quietMs: 3e3,
  /**
   * Silent for this long it counts as dead. On Iranian lines a good tunnel holds everything for 5 to 13 seconds
   * every half a minute and then goes on with nothing lost (a log of 2026-12-17); 0.9.8 moved after 8, and each
   * move cut every open connection. Below the 15 s after which Bridge connects all over (FAILOVER_AFTER_MS).
   */
  deadMs: 14e3,
  /** How long a spare gets to answer. */
  answerMs: 5e3,
  /** How long finding another tunnel may keep Bridge from connecting all over. */
  rescueMs: 25e3
};
var SteadyTunnel = class {
  constructor(active, hooks, times = STEADY) {
    this.active = active;
    this.hooks = hooks;
    this.times = times;
  }
  gate = new SwitchPort();
  spare;
  lastHeard = Date.now();
  timer;
  busy = false;
  opening = false;
  closed = false;
  spareDue = 0;
  spareFails = 0;
  spareChecked = 0;
  rescueSince = 0;
  /** How often another tunnel took over. */
  moves = 0;
  async start() {
    const port = await this.gate.open(this.active.port);
    this.lastHeard = Date.now();
    this.timer = setInterval(() => void this.tick(), 500);
    return { port, via: this.active.via, stop: () => this.close() };
  }
  /** Something got an answer through it, so it doesn't have to be asked. */
  heard() {
    this.lastHeard = Date.now();
  }
  /** It went silent and another is being opened in its place: connecting all over would only take longer. */
  get rescuing() {
    return this.rescueSince > 0 && Date.now() - this.rescueSince < this.times.rescueMs;
  }
  async close() {
    if (this.closed) return;
    this.closed = true;
    clearInterval(this.timer);
    this.gate.close();
    await Promise.all([this.active, this.spare].map((t) => t?.stop().catch(() => void 0)));
  }
  ended(t) {
    return !!t.child && (t.child.exitCode !== null || t.child.signalCode !== null);
  }
  async tick() {
    if (this.closed) return;
    if (!this.hooks.inUse()) return void (this.lastHeard = Date.now());
    void this.tendSpare();
    const quiet = Date.now() - this.lastHeard >= this.times.quietMs;
    if (this.busy || !(quiet || this.ended(this.active))) return;
    this.busy = true;
    try {
      await this.check();
    } catch (e) {
      this.hooks.log(`${this.hooks.name}: ${e instanceof Error ? e.message : e}`, "warn");
    } finally {
      this.busy = false;
    }
  }
  async check() {
    const { active } = this;
    const { answerMs, deadMs, quietMs } = this.times;
    if (!this.ended(active)) {
      const since = this.lastHeard;
      const left = deadMs - (Date.now() - since);
      const ok = await this.hooks.answers(active.port, Math.max(left, quietMs), () => this.closed || this.lastHeard !== since || this.ended(active));
      if (this.closed) return;
      if (ok || this.lastHeard !== since) {
        this.rescueSince = 0;
        return void (ok && this.heard());
      }
    }
    const spare = this.spare;
    if (spare && !this.ended(spare) && await this.hooks.answers(spare.port, answerMs) && !this.closed && this.spare === spare) return this.move(spare, "went silent, so its spare takes over");
    if (this.closed) return;
    if (!await this.hooks.carrier()) return void (this.lastHeard = Date.now() - this.times.quietMs + 1e3);
    if (this.closed) return;
    if (spare && this.spare === spare) this.dropSpare();
    this.rescueSince ||= Date.now();
    this.hooks.log(`${this.hooks.name} went silent; opening another tunnel in its place without disconnecting`, "warn");
    let done = false;
    const halt = () => done || this.closed || !this.hooks.inUse();
    const tries = [0, 1].map(async () => {
      const t = await this.hooks.open(halt, false);
      if (halt()) {
        await t.stop().catch(() => void 0);
        throw new Error("not needed");
      }
      done = true;
      return t;
    });
    const won = await Promise.any(tries).catch((e) => {
      if (!this.closed) this.hooks.log(`${this.hooks.name}: no other tunnel opened (${e.errors[0] instanceof Error ? e.errors[0].message : e.errors[0]})`, "warn");
      return void 0;
    });
    if (won) await this.move(won, "is on another tunnel now");
  }
  async move(to, how) {
    const old = this.active;
    this.active = to;
    if (this.spare === to) this.spare = void 0;
    this.gate.switchTo(to.port);
    this.rescueSince = 0;
    this.moves++;
    this.heard();
    this.spareDue = Date.now() + 1e3;
    this.hooks.log(`${this.hooks.name} ${how}; the VPN stayed connected`);
    await old.stop().catch(() => void 0);
  }
  dropSpare() {
    const spare = this.spare;
    this.spare = void 0;
    void spare?.stop().catch(() => void 0);
    this.spareDue = Date.now() + this.times.spareAgainMs;
  }
  async tendSpare() {
    if (this.opening || this.closed) return;
    this.opening = true;
    try {
      const { spare } = this;
      if (spare) {
        if (this.ended(spare)) return this.dropSpare();
        if (Date.now() - this.spareChecked < this.times.spareCheckMs) return;
        this.spareChecked = Date.now();
        const ok = await this.hooks.answers(spare.port, this.times.answerMs) || await this.hooks.answers(spare.port, this.times.answerMs);
        if (!ok && this.spare === spare && Date.now() - this.lastHeard < this.times.quietMs) this.dropSpare();
        return;
      }
      if (this.hooks.noSpare) return;
      this.spareDue ||= Date.now() + this.times.spareAfterMs;
      if (Date.now() < this.spareDue || this.busy) return;
      const halt = () => this.closed || !this.hooks.inUse();
      try {
        const t = await this.hooks.open(halt, true);
        if (halt() || this.spare) return void await t.stop().catch(() => void 0);
        this.spare = t;
        this.spareChecked = Date.now();
        this.spareFails = 0;
        this.hooks.log(`${this.hooks.name}: a second tunnel is ready; if this one goes silent, apps move to it at once`);
      } catch {
        this.spareDue = Date.now() + Math.min(this.times.spareAgainMs * 2 ** this.spareFails++, this.times.spareAgainMaxMs);
      }
    } finally {
      this.opening = false;
    }
  }
};

// src/main/core.ts
function wayNames(hops) {
  return hops.map((h) => WAY_NAMES[h.kind] ?? h.kind).join(" \u2192 ") || "a free way";
}
function socksOutbound(port) {
  return { type: "socks", server: "127.0.0.1", server_port: port, version: "5" };
}
function portOpen(port) {
  return new Promise((resolve) => {
    const s = (0, import_node_net11.connect)({ host: "127.0.0.1", port });
    s.once("connect", () => {
      s.destroy();
      resolve(true);
    });
    s.once("error", () => resolve(false));
  });
}
function connectTime(ip, port, localAddress, timeoutMs = 3e3) {
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const s = (0, import_node_net11.connect)({ host: ip, port, localAddress });
    const timer = setTimeout(() => s.destroy(new Error("timeout")), timeoutMs);
    s.once("connect", () => {
      clearTimeout(timer);
      s.destroy();
      resolve(Math.max(1, Math.round(performance.now() - started)));
    });
    s.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
  });
}
function adapterIpv4(alias) {
  if (!alias) return void 0;
  return (0, import_node_os3.networkInterfaces)()[alias]?.find((a) => a.family === "IPv4" && !a.internal)?.address;
}
async function killProcess(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.removeAllListeners("exit");
  await new Promise((resolve) => {
    const until = Date.now() + KILL_WAIT_MS;
    const look = setInterval(() => {
      if (child.exitCode === null && child.signalCode === null && Date.now() < until) return;
      clearInterval(look);
      resolve();
    }, 20);
    if (process.platform === "win32" && child.pid) {
      (0, import_node_child_process9.execFile)("taskkill", ["/PID", String(child.pid), "/T", "/F"], { windowsHide: true }, (e) => e && child.kill());
    } else child.kill();
  });
}
async function endTrees(children) {
  const live = [...children].filter((c) => c.pid && c.exitCode === null && c.signalCode === null);
  if (!live.length) return;
  if (process.platform === "win32") await new Promise((done) => (0, import_node_child_process9.execFile)("taskkill", [...live.flatMap((c) => ["/PID", String(c.pid)]), "/T", "/F"], { windowsHide: true }, () => done()));
  for (const c of live) c.kill();
}
var KILL_WAIT_MS = 8e3;
var mbpsText = (v) => v === void 0 ? "-" : v.toFixed(1);
var speedLine = (r) => `down ${mbpsText(r.downMbps)} Mbps, up ${mbpsText(r.upMbps)} Mbps, ${Math.round(r.usedBytes / 1e6)} MB used${r.error ? ` (${r.error})` : ""}`;
var Cancelled = class extends Error {
  constructor() {
    super("Connecting was cancelled");
  }
};
var MAX_LOGS = 1e3;
var WARP_ATTEMPT_MS = 75e3;
var WARP_PEER_MS = 25e3;
var WARP_PREFER_WAIT_MS = 6e4;
var PSIPHON_READY_MS = 9e4;
var WARP_INSIDE_MS = 3e4;
var WARP_APART_MS = 4e4;
var RELAY_NEXT_MS = 2e4;
var RELAY_NEXT_TOR_MS = 2e4;
var RELAY_OWN_LINE_MS = 15e3;
var RELAY_SIGN_IN_MS = 45e3;
var RELAY_OWN_LINE_TOR_MS = 12e3;
var RELAY_REMEMBER_MS = 12 * 36e5;
var RELAY_REMEMBER_TOR_MS = 36e5;
var RELAY_DEAD_MS = 10 * 6e4;
var WARP_OWN_DEATHS = 2;
var WARP_OWN_DEAD_MS = 10 * 6e4;
var WARP_CARRY_MS = 15e3;
var TEST_END_MS = 15e3;
async function pauseUntil(ms, done) {
  const until = Date.now() + ms;
  while (!done() && Date.now() < until) await new Promise((r) => setTimeout(r, 100));
}
var WARP_SPARE = "-spare";
var EMERGENCY_NEXT_MS = 4e3;
var EMERGENCY_AGAIN_MS = 2e4;
var EMERGENCY_BETTER_MS = 10 * 6e4;
var WARP_EXTRA_SLOTS = 2;
var DIRECT_CHECK_EVERY_MS = 5e3;
var SNI_AFTER_FAILURE_MS = 5 * 60 * 1e3;
var SNI_LIST_WAIT_MS = 17e3;
var WARP_NO_WAY = "Free WARP could not connect on this network.";
var FIREFOX_PING_AFTER_MS = 5e3;
var WARP_HANDOFF_MS = 18e4;
var WARP_HANDOFF_STANDIN_MS = 3e4;
var WARP_PREFER_H3_MS = 5e3;
var WARP_PROOF_MS = 1e4;
var WARP_CHOKED_MS = 10 * 6e4;
var WARP_HEAD_START_MS = 6e3;
var WARP_WG_REGISTER_MS = 3e4;
var WARP_FIND_MORE_MS = 9e4;
var WARP_FIND_ROUNDS = 2;
var WARP_FIND_MAX = 12;
var WARP_FIND_ATTEMPT_MS = 3e4;
function firefoxNote(w) {
  return w.firefox === "start" ? ", started through Firefox VPN" : w.firefox ? ", all of it through Firefox VPN" : "";
}
var DIRECT_TEST_HOSTS = ["www.aparat.com", "www.digikala.com", "divar.ir"];
var DIRECT_TEST_URLS = DIRECT_TEST_HOSTS.map((h) => `http://${h}/`);
var RULE_RELOAD_DELAY_MS = 1500;
var SITES_TRAFFIC = "sites:";
var DIRECT_TIMEOUT = /open connection to (\d+\.\d+\.\d+\.\d+):\d+ using outbound\/direct\[direct\]: dial tcp \S+: i\/o timeout/;
var DIRECT_TIMEOUT_FLUSH_MS = 3e4;
var APP_SLOTS_MIN = 16;
var APP_SLOTS_SPARE = 8;
async function carriesTcpOnly(server) {
  const o = server.outbound;
  if (o.type === "http" || o.type === "ssh" || o.network === "tcp") return true;
  return o.type === "socks" && o.server === "127.0.0.1" && typeof o.server_port === "number" ? refusesUdp(o.server_port) : false;
}
async function clashPost(api, path) {
  await fetch(`http://127.0.0.1:${api.port}${path}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${api.secret}` },
    signal: AbortSignal.timeout(3e3)
  });
}
async function clashPut(api, path, body) {
  const res = await fetch(`http://127.0.0.1:${api.port}${path}`, {
    method: "PUT",
    headers: { Authorization: `Bearer ${api.secret}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(3e3)
  });
  if (!res.ok) throw new Error(`Clash API ${path}: HTTP ${res.status} ${await res.text()}`);
}
async function clashPatch(api, path, body) {
  const res = await fetch(`http://127.0.0.1:${api.port}${path}`, {
    method: "PATCH",
    headers: { Authorization: `Bearer ${api.secret}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(3e3)
  });
  if (!res.ok) throw new Error(`Clash API ${path}: HTTP ${res.status} ${await res.text()}`);
}
async function clashDelete(api, path) {
  await fetch(`http://127.0.0.1:${api.port}${path}`, {
    method: "DELETE",
    headers: { Authorization: `Bearer ${api.secret}` },
    signal: AbortSignal.timeout(3e3)
  });
}
async function clashGet(api, path, timeoutMs = 3e3) {
  const res = await fetch(`http://127.0.0.1:${api.port}${path}`, {
    headers: { Authorization: `Bearer ${api.secret}` },
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!res.ok) throw new Error(`Clash API ${path}: HTTP ${res.status} ${await res.text()}`);
  return await res.json();
}
async function launch(singBox, configFile, workDir, api, onLine) {
  const child = (0, import_node_child_process9.spawn)(singBox, ["run", "-c", configFile, "-D", workDir], { windowsHide: true });
  const feed = (isErr) => {
    let buf = "";
    return (chunk) => {
      buf += chunk.toString();
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || "";
      for (const l of lines) if (l.trim()) onLine(l, isErr);
    };
  };
  child.stdout?.on("data", feed(false));
  child.stderr?.on("data", feed(true));
  let exited = false;
  child.once("exit", () => exited = true);
  const deadline = Date.now() + 15e3;
  while (Date.now() < deadline) {
    if (exited) throw new Error("sing-box exited during startup (see Logs)");
    try {
      await clashGet(api, "/version", 1e3);
      return child;
    } catch {
      await new Promise((r) => setTimeout(r, 200));
    }
  }
  child.kill();
  throw new Error("sing-box did not become ready within 15 seconds");
}
var Core = class extends import_node_events.EventEmitter {
  constructor(paths) {
    super();
    this.paths = paths;
    (0, import_node_fs8.mkdirSync)(paths.dataDir, { recursive: true });
    this.firefox = new FirefoxVpn(paths.fox, (0, import_node_path5.join)(paths.dataDir, "firefox-vpn"), (text, level) => this.log(text, level));
    this.free = new FreeWays(
      paths.free,
      paths.tor,
      paths.lantern,
      (0, import_node_path5.join)(paths.dataDir, "free"),
      (text, level) => this.log(text, level),
      (child) => {
        this.warpChildren.add(child);
        child.once("exit", () => this.warpChildren.delete(child));
      },
      async (child) => {
        if (child) this.warpChildren.delete(child);
        await killProcess(child);
      }
    );
    this.own = new OwnWays(paths.ownways, paths.dataDir, this.free, (text, level) => this.log(text, level), async (child) => {
      if (child) this.warpChildren.delete(child);
      await killProcess(child);
    });
    this.resolver = new ServerResolver((0, import_node_path5.join)(paths.dataDir, "server-addresses.json"), (text, level) => this.log(text, level));
  }
  status = { state: "stopped" };
  logs = [];
  child;
  xrayChild;
  /** The servers the running xray.exe carries. */
  xrayServers = /* @__PURE__ */ new Set();
  /** aether.exe processes: several while WARP methods race, one once connected. */
  warpChildren = /* @__PURE__ */ new Set();
  /** The ones of warpChildren that tests started (never the tunnel in use). */
  testChildren = /* @__PURE__ */ new Set();
  /**
   * One of the user's own servers, for creating the WARP account through it when Cloudflare's
   * WARP service is blocked directly. Set by the app shell.
   */
  warpHelper;
  /** The online list of server names for the SNI finder (see snilist.ts). Set by the app shell. */
  sniList;
  /** Called when a saved WARP config's gateway stopped answering and the scan found another. */
  onWarpPeer;
  /** Whether the user has added Firefox VPN, which Free WARP may then use (see viaWarpAlone). */
  hasFirefox;
  /** True while "Find configs" runs; connecting waits for it. */
  scanningWarp = false;
  dnsRelay;
  /** The real Wi-Fi / Ethernet adapter while connected in a TUN mode. */
  realAdapter;
  api;
  proxyPort;
  /** SOCKS port that always exits through the VPN (see BuildOptions.probePort); set while running. */
  probePort;
  /** The WARP tunnel in use, if any; Aether keeps its exit country up to date. */
  wonWarp;
  /** Exit country Aether reported for the WARP tunnel in use, e.g. "DE". */
  get warpExit() {
    return this.wonWarp?.exit;
  }
  statsTimer;
  healthTimer;
  settings;
  lastTotals = { up: 0, down: 0, at: 0 };
  seenConns = /* @__PURE__ */ new Map();
  appTotals = /* @__PURE__ */ new Map();
  /** The other tool's adapter that "Other VPN" apps are handed to (TUN modes only), see handoff.ts. */
  handoffIf;
  handoffIps = /* @__PURE__ */ new Set();
  /** True while the TUN adapter is up (Full VPN, or Per-App without its driver). */
  tunUp = false;
  /** Per-App through the driver: its SOCKS details, while it runs (see perapp.ts). */
  redirect;
  /** bridge-perapp.exe while it redirects. */
  perAppRun;
  /** The app path behind each Per-App inbound (apps-in-N), for the traffic table. */
  slotPaths = [];
  /** Sites on the VPN in Per-App mode, as the user listed them (see setSites). */
  sites = [];
  /** Windows' DNS points at Bridge while this is set (see pointDnsHere). */
  dnsPointed = false;
  /** Removes Bridge's DNS rule if Bridge dies while connected (see startWatchdog). */
  watchdog;
  /** Servers in the running config's selector; switching between them needs no restart. */
  selectable = /* @__PURE__ */ new Set();
  resolver;
  /** Firefox VPN's core, started when the user signs in or connects to it. */
  firefox;
  /** Opera, VeePN, VPN Gate and Tor. */
  free;
  /** Psiphon through a friend, the Google relay and the DNS tunnel. */
  own;
  /**
   * Returns the server with its hostname replaced by a safely resolved IP (see resolve.ts).
   * Must run before TUN starts, so the lookups use the real network.
   */
  async pinAddress(server, quiet = false) {
    const host = server.outbound.server;
    if (typeof host !== "string") return server;
    const r = await this.resolver.resolve(host);
    if (!r) return server;
    if (!quiet && r.ip !== host) this.log(`Server ${host} -> ${r.ip} (${r.source})`);
    return { ...server, outbound: withServerIp(server.outbound, r.ip) };
  }
  /** Same as pinAddress, for a server's Xray outbound. */
  async pinXray(outbound, quiet = false) {
    const { host } = xrayServer(outbound);
    const r = host ? await this.resolver.resolve(host) : void 0;
    if (!r) return outbound;
    if (!quiet && r.ip !== host) this.log(`Server ${host} -> ${r.ip} (${r.source}, Xray)`);
    return xrayWithServerIp(outbound, r.ip);
  }
  xrayLine = (line) => {
    const level = /\[(Error)\]|Failed/.test(line) ? "error" : /\[Warning\]/.test(line) ? "warn" : "info";
    this.log(`[xray] ${line}`, level);
  };
  /** Starts xray.exe with one local SOCKS inbound per entry; resolves once the first port accepts connections. */
  async launchXray(entries, name, bindInterface) {
    const exe = this.paths.xray;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("Xray core not found; this server needs it (reinstall Bridge)");
    const file = (0, import_node_path5.join)(this.paths.dataDir, `${name}.json`);
    const withRelays = await Promise.all(entries.map(async (e) => needsRelay(e.outbound) ? { ...e, relayPort: await freePort() } : e));
    (0, import_node_fs8.writeFileSync)(file, JSON.stringify(buildXrayConfig(withRelays, "warning", bindInterface), null, 2));
    const child = (0, import_node_child_process9.spawn)(exe, ["run", "-c", file], { windowsHide: true });
    const feed = (chunk) => chunk.toString().split(/\r?\n/).filter((l) => l.trim()).forEach(this.xrayLine);
    child.stdout?.on("data", feed);
    child.stderr?.on("data", feed);
    let exited = false;
    child.once("exit", () => exited = true);
    const deadline = Date.now() + 1e4;
    while (Date.now() < deadline) {
      if (exited) throw new Error("Xray exited during startup (see Logs)");
      if (await portOpen(entries[0].port)) return child;
      await new Promise((r) => setTimeout(r, 150));
    }
    child.kill();
    throw new Error("Xray did not become ready within 10 seconds");
  }
  /** Resolves a server's address (pinAddress, or pinXray for a server Xray runs). */
  async pinServer(server, quiet = false) {
    if (server.engine !== "xray") return this.pinAddress(server, quiet);
    if (!server.xray) throw new Error("This server has no Xray settings; update its subscription or import it again");
    return { ...server, xray: await this.pinXray(server.xray, quiet) };
  }
  /**
   * Servers Xray runs (the one in use and the others kept ready) share one xray.exe, each on its
   * own local SOCKS port, and sing-box sees each as a SOCKS hop into it; so switching to or from
   * them needs no restart either. Takes servers already pinned (pinServer). If Xray can't start
   * and only the others need it, they are left out instead of failing the connection.
   */
  async viaXray(main2, alternates, bindInterface) {
    let forXray = [main2, ...alternates].filter((s) => s.engine === "xray" && s.xray);
    if (!forXray.length) return { server: main2, alternates };
    const essential = main2.engine === "xray";
    if (essential) this.progress("Starting Xray");
    const ports = /* @__PURE__ */ new Map();
    for (const s of forXray) ports.set(s.id, await freePort());
    const launch2 = (list3) => (
      // The server in use comes first: launchXray waits for its port.
      this.launchXray(list3.map((s) => ({ port: ports.get(s.id), outbound: s.xray, through: this.throughPort })), "xray-config", bindInterface)
    );
    try {
      this.xrayChild = await launch2(forXray);
    } catch (e) {
      this.log(`Xray did not start with the other servers ready, so switching to those needs a reconnect: ${e instanceof Error ? e.message : e}`, "warn");
      if (!essential) return { server: main2, alternates: alternates.filter((s) => s.engine !== "xray") };
      forXray = [main2];
      alternates = alternates.filter((s) => s.engine !== "xray");
      this.xrayChild = await launch2(forXray);
    }
    this.xrayServers = new Set(forXray.map((s) => s.id));
    this.xrayChild.once("exit", (code) => {
      if (this.status.state !== "running") return;
      this.log(`Xray stopped unexpectedly (exit code ${code})`, "error");
      if (!this.xrayServers.has(this.status.serverId ?? "")) return;
      void this.stop().then(() => this.setStatus({ state: "stopped", error: "Xray core stopped unexpectedly, see Logs" }));
    });
    const others = forXray.length - (essential ? 1 : 0);
    const what = essential ? `${main2.name}${others ? ` and ${others} other server(s)` : ""}` : `${others} other server(s)`;
    this.log(`Using Xray core for ${what}${bindInterface ? `, bound to "${bindInterface}"` : ""}`);
    if (essential && needsRelay(main2.xray)) this.log(`${main2.name} has no TLS, REALITY or VLESS Encryption: the VPN hop itself is not encrypted`, "warn");
    const hop = (s) => ports.has(s.id) ? { ...s, outbound: socksOutbound(ports.get(s.id)) } : s;
    return { server: hop(main2), alternates: alternates.map(hop) };
  }
  /** Counts start() calls, so a slow start that was cancelled can't mistake a newer one for itself. */
  startGen = 0;
  /** Throws Cancelled when the user disconnected (or connected again) while this start was still running. */
  checkCancelled(gen) {
    if (this.status.state !== "starting" || gen !== this.startGen) throw new Cancelled();
  }
  get warpDir() {
    return (0, import_node_path5.join)(this.paths.dataDir, "warp");
  }
  get ownWarpAccount() {
    return { config: (0, import_node_path5.join)(this.warpDir, "aether.toml"), verify: false };
  }
  sharedAccountDir(serverId) {
    return (0, import_node_path5.join)(this.warpDir, "shared", serverId);
  }
  /** The account a config received as a link runs on, written out from its link. */
  sharedWarpAccount(server) {
    const dir = this.sharedAccountDir(server.id);
    (0, import_node_fs8.mkdirSync)(dir, { recursive: true });
    const file = (0, import_node_path5.join)(dir, WARP_IDENTITY_FILE);
    if (!(0, import_node_fs8.existsSync)(file)) (0, import_node_fs8.writeFileSync)(file, parseWarpShareLink(server.link).identity);
    return { config: (0, import_node_path5.join)(dir, "aether.toml"), verify: true };
  }
  /** Forgets the account of a received config when the config is deleted. */
  removeSharedWarpAccount(serverId) {
    (0, import_node_fs8.rmSync)(this.sharedAccountDir(serverId), { recursive: true, force: true });
  }
  /**
   * Makes a share link for a WARP server or config. It gets a new WARP account of its own, so
   * the person receiving it needs no access to Cloudflare's sign-up service and the sender's own
   * account stays private. The link is the only copy of that account Bridge keeps.
   */
  async shareWarpLink(server) {
    if (!isWarp(server) || !server.warp) throw new Error("Not a WARP server");
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    const dir = (0, import_node_path5.join)(this.warpDir, `share-${(0, import_node_crypto6.randomUUID)()}`);
    (0, import_node_fs8.mkdirSync)(dir, { recursive: true });
    try {
      await this.registerWarp(() => void 0, dir);
      if (server.warp.method === "wireguard") return warpShareLink({ method: "auto" }, (0, import_node_fs8.readFileSync)((0, import_node_path5.join)(dir, WARP_IDENTITY_FILE), "utf8"), "Free WARP");
      return warpShareLink(server.warp, (0, import_node_fs8.readFileSync)((0, import_node_path5.join)(dir, WARP_IDENTITY_FILE), "utf8"), server.name);
    } finally {
      (0, import_node_fs8.rmSync)(dir, { recursive: true, force: true });
    }
  }
  /** Starts aether.exe, logging its output under `tag`; `onLine` sees each message. */
  spawnAether(args, tag, onLine, quiet = false) {
    const env = { ...process.env, AETHER_MASQUE_H2_KEEPALIVE_SECS: "8", AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS: "10" };
    const child = (0, import_node_child_process9.spawn)(this.paths.aether, args, { windowsHide: true, cwd: this.warpDir, env });
    child.stdin?.end();
    this.warpChildren.add(child);
    child.once("exit", () => this.warpChildren.delete(child));
    const feed = (chunk) => {
      for (const l of chunk.toString().split(/\r?\n/)) {
        if (!l.trim()) continue;
        const { level, text } = parseWarpLine(l);
        if (!quiet) this.log(`[${tag}] ${text}`, level);
        onLine?.(text);
      }
    };
    child.stdout?.on("data", feed);
    child.stderr?.on("data", feed);
    return child;
  }
  /** The gateways given out lately (see takeGateway). */
  gatewaysUsed = /* @__PURE__ */ new Map();
  /**
   * launchWarp on a gateway that no other tunnel has: one, then another, and what time is left on
   * the ones Aether's scan finds. A hidden name is tried the other way round on the second.
   */
  async launchWarpApart(method, port, opts = {}) {
    const style = opts.style ?? this.helloStyle;
    if (method === "h3" && !opts.peer && (opts.fresh || !this.handoff)) {
      for (const peer of h3Gateways(opts.fresh ? void 0 : this.wonWarp?.peer)) {
        try {
          return await this.launchWarp(method, port, { ...opts, peer, timeoutMs: WARP_H3_GATEWAY_MS });
        } catch (e) {
          if (opts.halt?.()) throw e;
        }
      }
    }
    if (opts.peer || !takesGateway(method)) return this.launchWarp(method, port, { ...opts, style });
    const until = Date.now() + (opts.timeoutMs ?? WARP_ATTEMPT_MS);
    for (const s of [style, style === 0 ? 1 : 0]) {
      try {
        return await this.launchWarp(method, port, { ...opts, style: s, peer: takeGateway(this.gatewaysUsed), timeoutMs: WARP_OWN_GATEWAY_MS });
      } catch (e) {
        if (opts.halt?.()) throw e;
      }
    }
    return this.launchWarp(method, port, { ...opts, style, timeoutMs: Math.max(WARP_OWN_GATEWAY_MS, until - Date.now()) });
  }
  /** Gateways that let a tunnel open and then held its traffic, by "method peer", and when. */
  choked = /* @__PURE__ */ new Map();
  isChoked(w) {
    return Date.now() - (this.choked.get(`${w.method} ${w.peer}`) ?? 0) < WARP_CHOKED_MS;
  }
  /** The tunnel, once it has really carried something both ways and still does; closed and thrown out when it doesn't. */
  async proven(w, halt) {
    if (await provesItself(w.port, WARP_PROOF_MS, halt)) {
      w.proven = true;
      return w;
    }
    this.warpChildren.delete(w.child);
    void killProcess(w.child);
    if (halt()) throw new Cancelled();
    if (!w.firefox) {
      this.choked.set(`${w.method} ${w.peer}`, Date.now());
      this.methodCuts.set(w.method, [...(this.methodCuts.get(w.method) ?? []).slice(-4), Date.now()]);
    }
    this.log(`Free WARP: ${warpLabel(w.method)}${w.peer ? ` via ${w.peer}` : ""} connected, but nothing got through it`, "warn");
    throw new Error(`${warpLabel(w.method)}: connected, but nothing got through`);
  }
  /** The WireGuard tunnel that is up: a second one on the same account would take its traffic. */
  wireguardChild;
  get helloStyle() {
    return this.readWarpState().helloStyle === 1 ? 1 : 0;
  }
  /**
   * Starts one WARP attempt; resolves once Aether serves a working tunnel on `port`. `peer` is a
   * saved gateway to use without scanning; `fresh` ignores the last working gateway.
   */
  async launchWarp(method, port, opts = {}) {
    const timeoutMs = opts.timeoutMs ?? (this.handoff ? this.handoffMs ?? WARP_HANDOFF_MS : WARP_ATTEMPT_MS);
    const account = opts.account ?? this.ownWarpAccount;
    const psiphon = this.psiphonChain && !opts.fresh ? { ...this.psiphonChain, port: await freePort() } : void 0;
    const name = opts.sni ?? masqueSni(this.readWarpState());
    const hidden = method === "h2-hidden";
    const style = hidden ? opts.style ?? this.helloStyle : void 0;
    const sni = !showsServerName(method) || opts.firefox ? void 0 : name;
    if (method === "wireguard" && this.wireguardChild?.exitCode === null && this.wireguardChild.signalCode === null) throw new Error("WireGuard: its account is in use by another tunnel");
    const relay = hidden ? await startHelloRelay(this.paths.hello, style) : void 0;
    if (opts.halt?.()) {
      relay?.stop();
      throw new Cancelled();
    }
    return new Promise((resolve, reject) => {
      const t0 = Date.now();
      let won;
      let exit;
      let gateway;
      let refused = 0;
      let stalls = [];
      const abroad = opts.fresh || method !== "h3" ? void 0 : this.handoff;
      const handoff = opts.firefox?.use === "start" ? { proxyPort: opts.firefox.port } : abroad;
      const child = this.spawnAether(warpArgs(method, port, account.config, opts.peer, opts.fresh, account.verify, psiphon, name, handoff, opts.firefox?.use === "all" ? opts.firefox.port : relay?.port), `warp ${method}`, (text) => {
        if (won) {
          won.exit ??= warpExitCountry(text);
          if (method !== "wireguard" && WARP_STALLED.test(text)) {
            won.stalled = true;
            if (opts.fresh) return;
            const now = Date.now();
            stalls = [...stalls.filter((t) => now - t < WARP_STALL_WINDOW_MS), now];
            const often = stalls.length >= WARP_STALLS_TO_SWITCH;
            if (often) stalls = [];
            void this.warpStalled(won, often);
          }
          return;
        }
        exit = warpExitCountry(text) ?? exit;
        gateway ??= warpGateway(text);
        if (WARP_EXIT_REFUSED.test(text) && ++refused >= WARP_MAX_EXIT_REFUSED) {
          clearTimeout(timer);
          child.kill();
          return reject(new Error(`${warpLabel(method)}: works, but Cloudflare gave it an exit in ${exit ?? "the refused country"} ${refused} times, so it can't give a foreign exit on this network`));
        }
        if (WARP_NO_IPV6.test(text)) {
          clearTimeout(timer);
          child.kill();
          return reject(new Error(`${warpLabel(method)}: this network has no IPv6`));
        }
        if (!warpReady(text, port)) return;
        clearTimeout(timer);
        resolve(
          won = {
            method,
            port,
            child,
            exit,
            peer: gateway,
            readyMs: Date.now() - t0,
            psiphonPort: psiphon?.port,
            sni,
            name,
            style,
            firefox: opts.firefox?.use,
            account,
            // With Psiphon inside, or a handshake made abroad, the tunnel can't simply be restarted.
            swappable: !opts.fresh && !psiphon && !abroad,
            wonAt: Date.now(),
            indirect: !!psiphon || !!abroad
          }
        );
      }, opts.quiet);
      opts.onChild?.(child);
      if (method === "wireguard") {
        this.wireguardChild = child;
        child.once("close", () => this.wireguardChild === child && (this.wireguardChild = void 0));
      }
      child.once("close", () => relay?.stop());
      if (opts.fresh) {
        this.testChildren.add(child);
        child.once("close", () => this.testChildren.delete(child));
      }
      let late = false;
      const timer = setTimeout(() => {
        late = true;
        child.kill();
      }, timeoutMs);
      for (const event of ["exit", "close"]) child.once(event, (code) => {
        clearTimeout(timer);
        if (!won) reject(new Error(`${warpLabel(method)}: ${late ? `no working gateway within ${timeoutMs / 1e3} s` : `stopped (exit code ${code})`}`));
      });
    });
  }
  /** Runs one aether.exe to the end (or until `timeoutMs`), for creating the WARP account. */
  runAether(args, timeoutMs) {
    const child = this.spawnAether(args, "warp");
    return new Promise((resolve) => {
      const timer = setTimeout(() => child.kill(), timeoutMs);
      child.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
  /**
   * Starts a plain local SOCKS proxy into one of the user's own servers (see warpHelper) and
   * returns its port and process, or undefined when there is no server to use or it doesn't start.
   */
  /** Starts a separate core that offers just this server on a local SOCKS port. */
  async launchLocalProxy(server, name, through) {
    const port = await freePort();
    if (server.engine === "xray" && server.xray) {
      if (through) throw new Error(`${server.name} runs on Xray, and only a sing-box server can run inside another tunnel`);
      return { port, child: await this.launchXray([{ port, outbound: await this.pinXray(server.xray, true) }], name, this.realAdapter) };
    }
    const api = { port: await freePort(), secret: (0, import_node_crypto6.randomUUID)() };
    const file = (0, import_node_path5.join)(this.paths.dataDir, `${name}.json`);
    (0, import_node_fs8.writeFileSync)(file, JSON.stringify(buildHelperConfig(await this.pinAddress(server, true), port, api, through), null, 2));
    return { port, child: await launch(this.paths.singBox, file, this.paths.dataDir, api, (line, isErr) => isErr && /FATAL/.test(line) && this.coreLine(line, true)) };
  }
  /** Runs `use` with this server on a local SOCKS port, and stops the core afterwards. */
  async withLocalProxy(server, name, use) {
    let child;
    try {
      const proxy = await this.launchLocalProxy(server, name);
      child = proxy.child;
      return await use(proxy.port);
    } finally {
      await killProcess(child);
    }
  }
  async startWarpHelper(cancelled) {
    const server = this.warpHelper?.();
    if (!server) {
      const port = await this.firefoxForWarp(cancelled);
      if (port) this.log("Free WARP: using Firefox VPN to reach Cloudflare's WARP service");
      return port ? { port } : void 0;
    }
    try {
      const { port, child } = await this.launchLocalProxy(server, "warp-helper");
      this.warpChildren.add(child);
      child.once("exit", () => this.warpChildren.delete(child));
      this.log(`Free WARP: using "${server.name}" to reach Cloudflare's WARP service`);
      return { port, child };
    } catch (e) {
      this.log(`Free WARP: could not start "${server.name}" to create the account (${e instanceof Error ? e.message : e})`, "warn");
      return void 0;
    }
  }
  /**
   * The last resort when Cloudflare's WARP sign-up is blocked and there is no server of the user's
   * own to make the account through: one of the starter accounts in Bridge's daily list, picked at
   * random. They are public, so one is only used until replaceStarterAccount makes the user's own
   * account through the tunnel it opens.
   */
  async useStarterAccount(dir) {
    for (const url of WARP_STARTER_LIST) {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(15e3) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const links = (await res.text()).split(/\r?\n/).filter((l) => l.startsWith(WARP_SHARE_SCHEME));
        if (!links.length) throw new Error("the list is empty");
        (0, import_node_fs8.writeFileSync)((0, import_node_path5.join)(dir, WARP_IDENTITY_FILE), parseWarpShareLink(links[Math.floor(Math.random() * links.length)]).identity);
        (0, import_node_fs8.writeFileSync)((0, import_node_path5.join)(dir, WARP_STARTER_MARK), url);
        this.log("Free WARP: Cloudflare's sign-up is blocked here, so Bridge connects with a starter account from its daily list and then makes your own account through it");
        return true;
      } catch (e) {
        this.log(`Free WARP: the starter accounts from ${new URL(url).hostname} didn't come (${e instanceof Error ? e.message : e})`, "warn");
      }
    }
    return false;
  }
  /**
   * Swaps a starter account (see useStarterAccount) for the user's own, made through the tunnel
   * that is up now, where Cloudflare's sign-up can be reached. Used from the next connection.
   */
  async replaceStarterAccount() {
    if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_STARTER_MARK)) || !this.probePort) return;
    const dir = (0, import_node_path5.join)(this.warpDir, `own-${(0, import_node_crypto6.randomUUID)()}`);
    (0, import_node_fs8.mkdirSync)(dir, { recursive: true });
    try {
      this.log("Free WARP: making your own WARP account through the tunnel");
      await this.runAether(warpRegisterArgs((0, import_node_path5.join)(dir, "aether.toml"), [], this.probePort), 6e4);
      const made = (0, import_node_path5.join)(dir, WARP_IDENTITY_FILE);
      if (!(0, import_node_fs8.existsSync)(made)) return this.log("Free WARP: your own account could not be made yet; Bridge tries again next time", "warn");
      (0, import_node_fs8.writeFileSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE), (0, import_node_fs8.readFileSync)(made, "utf8"));
      (0, import_node_fs8.rmSync)((0, import_node_path5.join)(this.warpDir, WARP_STARTER_MARK), { force: true });
      this.log("Free WARP: your own WARP account is ready and is used from the next connection");
    } finally {
      (0, import_node_fs8.rmSync)(dir, { recursive: true, force: true });
    }
  }
  get hasWireguard() {
    return (0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_WG_IDENTITY_FILE));
  }
  /**
   * WireGuard races only once it has its account, never on a received config's, and not where the
   * user's WARP+ key would be lost: that is on the MASQUE account. A method chosen alone stays.
   */
  readyMethods(methods, shared = false) {
    return methods.length < 2 || this.hasWireguard && !shared && !this.readWarpState().plusOriginalLicense ? methods : methods.filter((m) => m !== "wireguard");
  }
  /**
   * Where the firewall stops every way that was raced, WireGuard, if it wasn't among them, may be
   * the one that gets through; its account is made first when there is none.
   */
  async wireguardAtLast(account, check, halt, opts = {}) {
    this.log(`Free WARP: no other way got through, so Bridge tries WireGuard${this.hasWireguard ? "" : ", which needs an account of its own first"}`);
    this.progress("No way through yet; trying WireGuard");
    if (!this.hasWireguard) await this.runAether(warpRegisterArgs(account.config, ["--fragment"], void 0, "wg"), WARP_WG_REGISTER_MS);
    check();
    if (!this.hasWireguard) return void 0;
    return this.launchWarp("wireguard", await freePort(), { ...opts, account, halt, timeoutMs: WARP_WG_REGISTER_MS }).then((w) => this.proven(w, halt)).catch((e) => {
      check();
      this.log(`Free WARP: ${e instanceof Error ? e.message : e}`);
      return void 0;
    });
  }
  /** Makes WireGuard's account through the tunnel that is up now, so WireGuard joins the race from the next connection. */
  async addWireguardAccount() {
    if (this.hasWireguard || !this.probePort || this.status.state !== "running") return;
    this.log("Free WARP: making an account for WireGuard through the tunnel");
    await this.runAether(warpRegisterArgs((0, import_node_path5.join)(this.warpDir, "aether.toml"), [], this.probePort, "wg"), 6e4);
    this.log(this.hasWireguard ? "Free WARP: WireGuard is ready and is tried from the next connection" : "Free WARP: the WireGuard account could not be made yet; Bridge tries again next time", this.hasWireguard ? "info" : "warn");
  }
  /**
   * Creates a WARP account in `dir`, trying each way in WARP_REGISTER_TRIES until one works.
   * While connected, the VPN itself is tried first: it reaches a blocked sign-up service.
   */
  async registerWarp(checkCancelled, dir = this.warpDir) {
    const config = (0, import_node_path5.join)(dir, "aether.toml");
    const done = () => (0, import_node_fs8.existsSync)((0, import_node_path5.join)(dir, WARP_IDENTITY_FILE));
    this.log(dir === this.warpDir ? "Free WARP: creating a WARP account (first use only, can take a few minutes)" : "Free WARP: creating a separate WARP account");
    this.progress("Creating a free WARP account (first time only)");
    if (this.status.state === "running" && this.probePort) {
      this.log("Free WARP: creating the account through the VPN");
      await this.runAether(warpRegisterArgs(config, [], this.probePort), 6e4);
      if (done()) return this.log("Free WARP: account created");
    }
    for (const t of WARP_REGISTER_TRIES) {
      const cancelled = () => {
        try {
          checkCancelled();
          return false;
        } catch {
          return true;
        }
      };
      const helper = t.via ? await this.startWarpHelper(cancelled) : void 0;
      checkCancelled();
      if (t.via && !helper) continue;
      this.log(`Free WARP: creating the account ${t.label}`);
      await this.runAether(warpRegisterArgs(config, t.args, helper?.port), t.timeoutMs);
      if (helper?.child) {
        this.warpChildren.delete(helper.child);
        await killProcess(helper.child);
      } else if (helper && this.status.state !== "starting") this.leaveFirefoxIfUnused();
      checkCancelled();
      if (done()) return this.log("Free WARP: account created");
    }
    if (dir === this.warpDir && await this.useStarterAccount(dir)) return;
    const via = this.warpHelper?.() ? "" : " Adding one of your own servers, or Firefox VPN, lets Bridge create it through that.";
    throw new Error(`Free WARP: could not create a WARP account, because Cloudflare's WARP service is blocked on this network right now (see Logs).${via}`);
  }
  /**
   * For the free WARP server, starts aether.exe and returns the server as sing-box should see
   * it: a SOCKS hop into Aether. With method "auto", the MASQUE methods all run at once (each on
   * its own port) and the first one that carries real traffic wins; the others are stopped.
   */
  /** Firefox VPN: turns on its core's proxy and connects sing-box to that local SOCKS port. */
  async viaFirefox(server, gen) {
    const where2 = server.firefox?.location;
    this.log(`Firefox VPN: connecting${where2 ? ` in ${where2}` : " (recommended location)"}`);
    this.progress("Connecting to Firefox VPN");
    const port = await this.firefox.connect(
      where2,
      async (p) => await quickPing(p, 6e3) !== void 0,
      () => this.status.state !== "starting" || gen !== this.startGen
    );
    this.checkCancelled(gen);
    this.log(`Firefox VPN connected (local SOCKS ${port})`);
    const inner = server.firefox?.psiphon ? await this.psiphonInFirefox(server.firefox.psiphon, port, gen) : void 0;
    return { ...server, outbound: socksOutbound(inner ?? port) };
  }
  // ---------- one way inside another ----------
  /** One of the user's own servers, for a hop that names it. */
  findServer;
  /**
   * Opens one tunnel on a local SOCKS port: straight from this computer, or through the one on
   * `o.through`. `warp` opens plain WARP, which connecting and testing do differently.
   */
  async openHop(hop, o, warp) {
    const tracked = (child, port) => ({
      port,
      child,
      stop: async () => {
        this.warpChildren.delete(child);
        await killProcess(child);
      }
    });
    switch (hop.kind) {
      case "opera":
      case "veepn":
      case "onevpn":
      case "vpngate":
        return this.free.openNetwork(hop.kind, hop.location, o);
      case "tor":
        return this.free.openTor(hop.location, o);
      case "lantern":
        return this.free.openLantern(hop.location, o);
      case "firefox":
        return {
          port: await this.firefox.connect(hop.location, async (p) => await quickPing(p, 6e3) !== void 0, o.cancelled, void 0, o.through),
          stop: () => this.firefox.disconnect()
        };
      case "server": {
        const server = hop.serverId ? this.findServer?.(hop.serverId) : void 0;
        if (!server) throw new Error("The server chosen for this tunnel is gone; pick another one");
        const { port, child } = await this.launchLocalProxy(server, `hop-${this.hopFile = (this.hopFile + 1) % 8}`, o.through);
        this.warpChildren.add(child);
        child.once("exit", () => this.warpChildren.delete(child));
        const opened2 = tracked(child, port);
        for (let i = 0; i < 3 && !o.cancelled(); i++) if (await quickPing(port, 6e3) !== void 0) return opened2;
        await opened2.stop();
        throw new Error(`${server.name} did not answer`);
      }
      case "warp": {
        if (!o.through) return this.testingWays ? warp() : this.steadyTunnel("WARP", o.cancelled, (halt, spare) => this.openWarpApart(halt, false, spare));
        if (!this.paths.aether || !(0, import_node_fs8.existsSync)(this.paths.aether)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
        (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
        if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) {
          this.log("Free WARP: creating a WARP account through the outer tunnel");
          await this.runAether(warpRegisterArgs((0, import_node_path5.join)(this.warpDir, "aether.toml"), [], o.through), 6e4);
          if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) throw new Error("could not create a WARP account through the outer tunnel");
        }
        const through = o.through;
        const inside = async (halt) => {
          let last;
          for (let i = 0; i < 3; i++) {
            if (halt()) throw new Cancelled();
            try {
              const w = await this.launchWarp("h2", await freePort(), { peer: takeGateway(this.gatewaysUsed), timeoutMs: WARP_INSIDE_MS, fresh: true, account: this.ownWarpAccount, firefox: { use: "all", port: through }, halt }).then((up) => this.proven(up, halt));
              return { ...tracked(w.child, w.port), stalled: () => !!w.stalled };
            } catch (e) {
              last = e;
            }
          }
          throw last;
        };
        return this.testingWays ? inside(o.cancelled) : this.steadyTunnel(`WARP through ${WAY_NAMES[o.inside] ?? "your server"}`, o.cancelled, inside, through);
      }
      case "google":
      case "dns":
        return this.own.open(hop.kind, o);
      case "friend":
      case "psiphon": {
        const friend = hop.kind === "friend";
        const bin = this.paths.psiphon;
        if (!bin || !(0, import_node_fs8.existsSync)(bin) || !this.paths.aether || !(0, import_node_fs8.existsSync)(this.paths.aether)) throw new Error("Psiphon (psiphon-tunnel-core.exe) not found; reinstall Bridge");
        (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
        const port = await freePort();
        const data = (0, import_node_path5.join)(this.warpDir, friend ? "friend-psiphon" : `${o.inside ?? "own"}-psiphon`);
        const start = () => this.spawnAether([...psiphonArgs(port, friend ? void 0 : o.through, data, bin, friend ? void 0 : hop.location), ...friend ? ["--psiphon-config", this.own.friendConfig()] : []], friend ? "friend" : "psiphon", (text) => locked ||= /tryDatastoreOpenDB/.test(text));
        let locked = false;
        let child = start();
        let retried = false;
        const opened2 = () => tracked(child, port);
        const deadline = Date.now() + PSIPHON_READY_MS;
        while ((child.exitCode === null || locked && !retried) && Date.now() < deadline && !o.cancelled()) {
          if (locked && !retried) {
            retried = true;
            if (await stopOrphans(bin, data).catch(() => 0)) {
              this.log("Psiphon: one left behind held its data file; stopped it and starting again");
              await opened2().stop();
              child = start();
            }
            continue;
          }
          if (await quickExit(port).catch(() => void 0)) return opened2();
          await new Promise((r) => setTimeout(r, 1e3));
        }
        const why = o.cancelled() ? "Cancelled" : child.exitCode !== null ? "Psiphon could not start (see the [psiphon] lines above)" : `Psiphon did not connect within ${PSIPHON_READY_MS / 1e3} s`;
        await opened2().stop();
        throw new Error(why);
      }
    }
  }
  // ---------- emergency mode ----------
  /** The user's own servers and public configs that emergency mode may use, best first (from index.ts). */
  emergencyServers;
  emergency;
  get emergencyFile() {
    return (0, import_node_path5.join)(this.paths.dataDir, "emergency.json");
  }
  readEmergency() {
    try {
      const m = JSON.parse((0, import_node_fs8.readFileSync)(this.emergencyFile, "utf8"));
      return { ok: m.ok ?? {}, dead: m.dead ?? {} };
    } catch {
      return { ok: {}, dead: {} };
    }
  }
  noteEmergency(way, what) {
    const m = this.readEmergency();
    m[what][hopsKey(way.hops)] = Date.now();
    if (what === "ok") delete m.dead[hopsKey(way.hops)];
    try {
      (0, import_node_fs8.writeFileSync)(this.emergencyFile, JSON.stringify(m));
    } catch {
    }
  }
  /** Everything emergency mode can use now. Never Firefox VPN, which spends the user's monthly data. */
  emergencyWays() {
    const kinds = ["warp", ...FREE_KINDS, ...this.own.ready()];
    const servers = (this.emergencyServers?.() ?? []).map((s) => ({ hops: [{ kind: "server", serverId: s.id }], name: s.name }));
    const all = [...kinds.map((kind) => ({ hops: [{ kind }], name: WAY_NAMES[kind] })), ...servers];
    return emergencyOrder(all, this.readEmergency(), Date.now());
  }
  /** Opens one way for emergency mode and makes sure it really carries what is blocked here. */
  async openProven(c, halt) {
    const opened2 = await this.openHop(c.hops[0], { cancelled: halt, apart: this.emergency?.way.hops[0].kind === "tor" ? "emergency" : void 0 }, () => this.openWarpApart(halt));
    if (opened2.child) this.testChildren.delete(opened2.child);
    try {
      const slow = isSlowWay(c.hops);
      if (await quickPing(opened2.port, slow ? 2e4 : 8e3) === void 0 && !halt() && await quickPing(opened2.port, slow ? 2e4 : 8e3) === void 0) throw new Error("connected, but nothing got through");
      if (!slow && !halt() && !await opensBlocked(opened2.port)) throw new Error("connected, but no blocked site opened through it");
      return opened2;
    } catch (e) {
      await opened2.stop().catch(() => void 0);
      throw e;
    }
  }
  /** Tries these ways side by side and tells the status about each. */
  async raceEmergency(ways, cancelled) {
    const tries = [];
    const show = (progress) => {
      const emergency = tries.map((x) => ({ ...x }));
      if (this.status.state === "starting") this.setStatus({ ...this.status, emergency, ...progress ? { progress } : {}, hops: tries.filter((x) => x.state === "trying").slice(-1)[0]?.hops ?? this.status.hops });
      else if (this.status.state === "running") this.setStatus({ ...this.status, emergency });
    };
    const mark = (c, state) => {
      const t = tries.find((x) => x.hops === c.hops);
      if (t) t.state = state;
      else tries.push({ hops: c.hops, state });
    };
    const won = await raceWays(ways, {
      open: (c, halt) => this.openProven(c, halt),
      cancelled,
      staggerMs: EMERGENCY_NEXT_MS,
      onTry: (c, running) => {
        this.log(`Emergency mode: trying ${c.name}${running.length > 1 ? ` beside ${running.length - 1} other(s)` : ""}`);
        mark(c, "trying");
        show(`Trying every way: ${c.name}`);
      },
      onFail: (c, error) => {
        this.log(`Emergency mode: ${c.name} doesn't work now (${error})`, "warn");
        mark(c, "failed");
        show();
      }
    });
    if (won) {
      for (let i = tries.length - 1; i >= 0; i--) if (tries[i].state === "trying" && tries[i].hops !== won.way.hops) tries.splice(i, 1);
      mark(won.way, "on");
      this.noteEmergency(won.way, "ok");
      show();
    }
    return won;
  }
  sideWay;
  /**
   * Runs `use` through whichever way opens first, for what this network doesn't let through by itself: an
   * update, for example. Connected, that is the VPN. Connecting meanwhile ends it. `slow`: ways good only for
   * a few kilobytes count too.
   */
  async withAnyWay(use, slow = false) {
    const stop = new AbortController();
    if (this.vpnPort) return use(this.vpnPort, stop.signal);
    if (this.status.state !== "stopped" || this.sideWay || this.scanningWarp) throw new Error("Bridge is busy; try again in a moment");
    const gen = this.startGen;
    const cancelled = () => this.status.state !== "stopped" || gen !== this.startGen;
    let done = () => void 0;
    this.sideWay = new Promise((r) => done = r);
    const watch = setInterval(() => cancelled() && stop.abort(), 200);
    let opened2;
    try {
      const won = await this.raceEmergency(this.emergencyWays().filter((c) => slow || !isSlowWay(c.hops)), cancelled);
      opened2 = won?.opened;
      if (!won) throw new Error(cancelled() ? "Cancelled" : "No way got through");
      this.log(`Going through ${won.way.name} for this`);
      return await use(won.opened.port, stop.signal);
    } finally {
      clearInterval(watch);
      await opened2?.stop().catch(() => void 0);
      this.sideWay = void 0;
      done();
    }
  }
  async viaEmergency(server, gen) {
    this.progress("Trying every way");
    const won = await this.raceEmergency(this.emergencyWays(), () => this.status.state !== "starting" || gen !== this.startGen);
    this.checkCancelled(gen);
    if (!won) throw new Error("No way got through. Check that your internet works at all, or set up one more way on the Servers page.");
    const port = new SwitchPort();
    await port.open(won.opened.port);
    this.emergency = { port, way: won.way, opened: won.opened, gen, looking: false, lookedAt: 0, timer: setInterval(() => void this.findBetterEmergency(), EMERGENCY_BETTER_MS) };
    this.openedWay = { hops: won.way.hops, failed: [] };
    this.log(`Emergency mode: connected with ${won.way.name}`);
    return { ...server, outbound: socksOutbound(port.port) };
  }
  /** The way in use went silent: the others are tried while the VPN stays up, and the first that works takes over. */
  async emergencyFailing() {
    const e = this.emergency;
    if (!e || e.looking || Date.now() - e.lookedAt < EMERGENCY_AGAIN_MS) return;
    e.looking = true;
    let again = 0;
    try {
      if (await answers(e.opened.port, isSlowWay(e.way.hops) ? 15e3 : 5e3)) return;
      this.log(`Emergency mode: ${e.way.name} stopped carrying traffic, so Bridge looks for another way`, "warn");
      if (this.status.health?.internet?.ok) this.noteEmergency(e.way, "dead");
      const moved = await this.moveEmergency(e, this.emergencyWays(), () => this.failingSince === void 0);
      if (!moved && this.emergency === e && this.failingSince !== void 0) {
        again = Date.now();
        this.log("Emergency mode: nothing got through; trying again soon", "warn");
      }
    } finally {
      e.looking = false;
      e.lookedAt = again;
    }
  }
  /** On Tor, the Google relay, the DNS tunnel or VPN Gate: whether a faster way opens again. */
  async findBetterEmergency() {
    const e = this.emergency;
    if (!e || e.looking || !isSlowWay(e.way.hops) || this.status.state !== "running") return;
    e.looking = true;
    try {
      await this.moveEmergency(e, this.emergencyWays().filter((c) => !isSlowWay(c.hops)), () => false);
    } finally {
      e.looking = false;
    }
  }
  async moveEmergency(e, ways, enough) {
    const gone = () => this.emergency !== e || this.status.state !== "running";
    const won = await this.raceEmergency(ways, () => gone() || enough());
    if (!won) return false;
    if (gone()) {
      await won.opened.stop();
      return false;
    }
    const before = e.opened;
    Object.assign(e, { way: won.way, opened: won.opened });
    e.port.switchTo(won.opened.port);
    this.failingSince = void 0;
    this.openedWay = { hops: won.way.hops, failed: [] };
    this.log(`Emergency mode: moved to ${won.way.name} without disconnecting`);
    this.setStatus({ ...this.status, hops: won.way.hops, health: void 0, exit: void 0, switchedAt: Date.now() });
    void before.stop().catch(() => void 0);
    if (this.api) await this.setQuic(this.api, !await refusesUdp(won.opened.port));
    return true;
  }
  /** Each server that is a tunnel of its own has its own settings file: the full test opens several at once. */
  hopFile = 0;
  hopName(hop) {
    return hop.kind === "server" ? this.findServer?.(hop.serverId ?? "")?.name ?? "your server" : WAY_NAMES[hop.kind];
  }
  /** What carried the way in use, for the status: the tunnels really opened, and the relays that didn't answer before. */
  openedWay;
  wayStatus() {
    const way = this.openedWay;
    return { hops: way?.hops, relaysFailed: way?.failed.length ? way.failed : void 0 };
  }
  /**
   * Psiphon, Opera, VeePN, Tor, or the advanced connection: opens the tunnels in order and gives sing-box
   * the last one's port. A single one whose relay is automatic goes through openRelayed.
   */
  async viaWay(server, gen) {
    const { hops, relay } = server.way;
    const cancelled = () => this.status.state !== "starting" || gen !== this.startGen;
    const watch = (name, opened2) => {
      if (opened2.child) this.testChildren.delete(opened2.child);
      opened2.child?.once("exit", (code) => this.status.state === "running" && gen === this.startGen && this.log(`${name} stopped unexpectedly (exit code ${code})`, "error"));
    };
    if (hops.length === 1 && relay !== "none") {
      const won = await this.openRelayed(hops[0], cancelled);
      this.checkCancelled(gen);
      if (won.outer) watch(this.hopName({ kind: won.relay }), won.outer);
      watch(this.hopName(hops[0]), won.opened);
      return { ...server, outbound: socksOutbound(won.opened.port) };
    }
    let outer;
    for (const hop of hops) {
      const name = this.hopName(hop);
      const inside = outer && this.hopName(outer.hop);
      this.log(`Connecting to ${name}${hop.location ? ` (${hop.location})` : ""}${inside ? ` through ${inside}` : ""}`);
      this.progress(inside ? `Connecting ${name} through ${inside}` : `Connecting to ${name}`, hops);
      const opened2 = await this.openHop(hop, { through: outer?.opened.port, inside: outer?.hop.kind, cancelled, progress: (text) => this.progress(text) }, () => this.openWarpApart(cancelled));
      this.checkCancelled(gen);
      this.log(`${name} connected (local SOCKS ${opened2.port})`);
      watch(name, opened2);
      outer = { hop, opened: opened2 };
    }
    this.openedWay = { hops, failed: [] };
    return { ...server, outbound: socksOutbound(outer.opened.port) };
  }
  /**
   * Opens `hop` through whichever relay gets it there: the computer's own line or another free way. The
   * next relay starts when one fails, or has been silent for a while; the first that carries a request
   * wins and the others are stopped. Bridge starts with it next time.
   */
  async openRelayed(hop, cancelled, skip = []) {
    const name = this.hopName(hop);
    const called = (r) => r === "none" ? "your own internet" : this.hopName({ kind: r });
    const dead = this.deadRelay && this.deadRelay.kind === hop.kind && Date.now() - this.deadRelay.at < RELAY_DEAD_MS ? this.deadRelay.relay : void 0;
    const last = this.lastRelay(hop.kind);
    const order = relayOrder(hop.kind, last, dead, this.relaysSeen(hop.kind)).filter((r) => !skip.includes(r));
    const failed = [];
    const errors = [];
    let won;
    const halt = () => cancelled() || !!won;
    let signingIn = false;
    const attempt = async (relay2) => {
      let outer;
      let opened3;
      try {
        if (relay2 !== "none") outer = await this.openHop({ kind: relay2 }, { cancelled: halt }, () => this.openWarpApart(halt));
        if (halt()) throw new Cancelled();
        const progress = relay2 === "none" ? (text) => (signingIn = true, this.progress(text)) : void 0;
        opened3 = await this.openHop(hop, { through: outer?.port, inside: relay2 === "none" ? void 0 : relay2, cancelled: halt, progress }, () => this.openWarpApart(halt));
        if (await quickPing(opened3.port, 8e3) === void 0 && await quickPing(opened3.port, 8e3) === void 0) throw new Error("connected, but nothing got through");
        if (halt()) throw new Cancelled();
        won = { relay: relay2, outer, opened: opened3 };
      } catch (e) {
        await opened3?.stop();
        await outer?.stop();
        if (halt()) return;
        failed.push(relay2);
        errors.push(`${called(relay2)}: ${e instanceof Error ? e.message : e}`);
        this.log(`${name}: no answer through ${called(relay2)} (${e instanceof Error ? e.message : e})`, "warn");
      }
    };
    const running = [];
    let before;
    for (const relay2 of order) {
      if (halt()) break;
      const trying = relay2 === "none" ? [hop] : [{ kind: relay2 }, hop];
      if (before !== void 0) {
        this.log(`${name}: ${called(before)} doesn't answer${failed.includes(before) ? "" : " yet"}, so Bridge tries ${called(relay2)}`);
        this.progress(relay2 === "none" ? `Connecting to ${name}` : `Switching the relay: connecting ${name} through ${called(relay2)}`, trying);
      } else {
        this.log(`Connecting to ${name}${hop.location ? ` (${hop.location})` : ""}${relay2 === "none" ? "" : ` through ${called(relay2)}`}`);
        this.progress(relay2 === "none" ? `Connecting to ${name}` : `Connecting ${name} through ${called(relay2)}`, trying);
      }
      before = relay2;
      const one = attempt(relay2);
      running.push(one);
      const slow = hop.kind === "tor" || relay2 === "tor";
      const helped = relay2 === "none" && !!last && last !== "none";
      const patience = hop.kind === "firefox" ? Infinity : helped ? slow ? RELAY_OWN_LINE_TOR_MS : RELAY_OWN_LINE_MS : slow ? RELAY_NEXT_TOR_MS : RELAY_NEXT_MS;
      await Promise.race([one, pauseUntil(patience, halt)]);
      if (relay2 === "none" && signingIn && hop.kind !== "tor") await Promise.race([one, pauseUntil(RELAY_SIGN_IN_MS, halt)]);
    }
    const all = Promise.all(running);
    await Promise.race([all, pauseUntil(Infinity, halt)]);
    if (cancelled()) {
      const open2 = won;
      await open2?.opened.stop();
      await open2?.outer?.stop();
      throw new Cancelled();
    }
    if (!won) throw new Error(`${name} could not connect through any relay: ${errors.join("; ")}`);
    const { relay, opened: opened2 } = won;
    this.log(`${name} connected${relay === "none" ? "" : ` through ${called(relay)}`} (local SOCKS ${opened2.port})`);
    this.rememberRelay(hop.kind, relay);
    this.openedWay = { hops: relay === "none" ? [hop] : [{ kind: relay }, hop], failed };
    return won;
  }
  // ---------- "Free, auto", and the free way the user's own configs go through ----------
  /** A free way's saved choices (its location, and whether it may use a relay), from its entry on the Servers page (index.ts). */
  savedWay;
  get autoFile() {
    return (0, import_node_path5.join)(this.paths.dataDir, "free-auto.json");
  }
  /** The free way "Free, auto" connected through last: it is tried first next time. */
  lastAuto() {
    try {
      return JSON.parse((0, import_node_fs8.readFileSync)(this.autoFile, "utf8")).last;
    } catch {
      return void 0;
    }
  }
  rememberAuto(kind) {
    try {
      (0, import_node_fs8.writeFileSync)(this.autoFile, JSON.stringify({ last: kind }));
    } catch {
    }
  }
  /** Whether this copy of Bridge has the program a free way needs. */
  wayInstalled(kind) {
    const has = (p) => !!p && (0, import_node_fs8.existsSync)(p);
    if (kind === "warp") return has(this.paths.aether);
    if (kind === "psiphon") return has(this.paths.psiphon) && has(this.paths.aether);
    if (kind === "firefox") return this.firefox.installed;
    return FREE_KINDS.includes(kind) && this.free.installed(kind);
  }
  /** A tunnel that ends by itself while connected: the health check then finds nothing answering, and Bridge connects again. */
  watchOpened(name, opened2, gen) {
    if (opened2.child) this.testChildren.delete(opened2.child);
    opened2.child?.once("exit", (code) => this.status.state === "running" && gen === this.startGen && this.log(`${name} stopped unexpectedly (exit code ${code})`, "error"));
  }
  /**
   * Opens one free way by itself, as picking it on the Servers page does: with its own location, and through
   * its relays (the own line first, then other free ways) unless they are off for it. WARP and Firefox VPN
   * open as they do inside a combined tunnel. Returns the local SOCKS port.
   */
  async openFreeAlone(kind, cancelled, gen) {
    const saved = this.savedWay?.(kind);
    const hop = { kind, location: saved?.location };
    const name = WAY_NAMES[kind] ?? kind;
    if (kind === "warp" || kind === "firefox" || saved?.relay === "none") {
      const opened2 = await this.openHop(hop, { cancelled, progress: (text) => this.progress(text) }, () => this.openWarpApart(cancelled));
      if (cancelled()) {
        await opened2.stop();
        throw new Cancelled();
      }
      this.watchOpened(name, opened2, gen);
      this.openedWay = { hops: [hop], failed: [] };
      return opened2.port;
    }
    const won = await this.openRelayed(hop, cancelled);
    if (won.outer) this.watchOpened(this.hopName({ kind: won.relay }), won.outer, gen);
    this.watchOpened(name, won.opened, gen);
    return won.opened.port;
  }
  /** "Free, auto": the installed free ways in turn (AUTO_FREE_ORDER, the one that worked last first) until one connects. */
  async openAutoFree(cancelled, gen) {
    const order = autoOrder(this.lastAuto()).filter((k) => this.wayInstalled(k));
    if (!order.length) throw new Error("No free way is installed; reinstall Bridge");
    const missed = [];
    for (const kind of order) {
      if (cancelled()) throw new Cancelled();
      const name = WAY_NAMES[kind];
      this.log(`Auto: trying ${name}`);
      this.progress(`Auto: trying ${name}`, [{ kind }]);
      try {
        const port = await this.openFreeAlone(kind, cancelled, gen);
        this.log(`Auto: connected through ${name}`);
        this.rememberAuto(kind);
        return { kind, port };
      } catch (e) {
        if (cancelled() || e instanceof Cancelled) throw e;
        this.log(`Auto: ${name} didn't connect (${e instanceof Error ? e.message : e})`, "warn");
        missed.push(name);
      }
    }
    throw new Error(`None of the free ways connected (${missed.join(", ")})`);
  }
  async viaAutoFree(server, gen) {
    const { port } = await this.openAutoFree(() => this.status.state !== "starting" || gen !== this.startGen, gen);
    this.checkCancelled(gen);
    return { ...server, outbound: socksOutbound(port) };
  }
  /** The local SOCKS port of the free way the user's own configs go through on this connection (Settings.through), if they do. */
  throughPort;
  /**
   * Opens the free way the user's own configs go through. If it doesn't connect, connecting stops there:
   * the config never goes straight instead, which the user chose against.
   */
  async openThrough(kind, gen) {
    const cancelled = () => this.status.state !== "starting" || gen !== this.startGen;
    const name = kind === "auto" ? "Free, auto" : WAY_NAMES[kind];
    this.log(`Your configs go through ${name}: opening it first`);
    this.progress(`Opening ${name} for your config`, kind === "auto" ? void 0 : [{ kind }]);
    try {
      let port;
      if (kind === "auto") port = (await this.openAutoFree(cancelled, gen)).port;
      else {
        if (!this.wayInstalled(kind)) throw new Error(`${name} is not installed`);
        port = await this.openFreeAlone(kind, cancelled, gen);
      }
      this.checkCancelled(gen);
      return { hops: this.openedWay?.hops ?? [], port };
    } catch (e) {
      if (cancelled() || e instanceof Cancelled) throw e;
      this.log(`${name} didn't connect (${e instanceof Error ? e.message : e}), so your configs couldn't go through it`, "error");
      throw new Error(`${name} didn't connect, so your configs couldn't go through it. Pick another way, or Straight.`);
    }
  }
  /** The relay that stopped carrying traffic while connected: the next connect leaves it for last. */
  deadRelay;
  /** Told by the app shell when the way in use went silent and Bridge is about to connect it again. */
  relayDied() {
    if (this.status.warp && !this.warpRelayed && !this.status.warpFirefox) {
      this.warpOwnDeaths = [...this.warpOwnDeaths.filter((t) => Date.now() - t < WARP_OWN_DEAD_MS), Date.now()];
      return;
    }
    if (this.status.warp && this.warpRelayed) {
      this.deadRelay = { kind: "warp", relay: this.warpRelayed.relay, at: Date.now() };
      return;
    }
    const hops = this.status.hops;
    if (!this.relayAuto || !hops?.length) return;
    this.deadRelay = { kind: hops[hops.length - 1].kind, relay: hops.length > 1 ? hops[0].kind : "none", at: Date.now() };
  }
  relayAuto = false;
  get relayFile() {
    return (0, import_node_path5.join)(this.paths.dataDir, "relays.json");
  }
  readRelays() {
    try {
      return JSON.parse((0, import_node_fs8.readFileSync)(this.relayFile, "utf8"));
    } catch {
      return {};
    }
  }
  lastRelay(kind) {
    const last = this.readRelays()[kind];
    return last && Date.now() - last.at < (last.relay === "tor" ? RELAY_REMEMBER_TOR_MS : RELAY_REMEMBER_MS) ? last.relay : void 0;
  }
  /** Which relays carried this network in the last full test on record, when that isn't long ago. */
  relaysSeen(kind) {
    const test = this.waysTested;
    if (!test?.finishedAt || Date.now() - test.finishedAt > RELAY_REMEMBER_MS) return {};
    const tried = test.tries.filter((x) => x.hops.length === 2 && x.hops[1].kind === kind && ["ok", "fail", "cut"].includes(x.state));
    return Object.fromEntries(tried.map((x) => [x.hops[0].kind, x.state === "ok"]));
  }
  rememberRelay(kind, relay) {
    const all = this.readRelays();
    if (this.lastRelay(kind) === relay) return;
    (0, import_node_fs8.writeFileSync)(this.relayFile, JSON.stringify({ ...all, [kind]: { relay, at: Date.now() } }));
  }
  // ---------- the full test ----------
  wayTest;
  testingWays = false;
  get waysTested() {
    if (!this.wayTest) {
      try {
        const saved = JSON.parse((0, import_node_fs8.readFileSync)((0, import_node_path5.join)(this.paths.dataDir, "way-test.json"), "utf8"));
        if (!saved.tries.some((x) => x.hops.some((h) => h.kind === "server"))) this.wayTest = saved;
      } catch {
        return void 0;
      }
    }
    return this.wayTest;
  }
  /** Ends the full test at once: the programs it started go now, so nothing waits for a tunnel that is still opening. */
  stopWayTest() {
    if (!this.testingWays) return;
    this.wayTestStop = true;
    void endTrees(this.warpChildren);
  }
  wayTestStop = false;
  /** Ends a running full test together with the programs it started; before Bridge quits. */
  async endWayTest() {
    this.stopWayTest();
    for (let i = 0; i < 80 && this.testingWays; i++) await new Promise((r) => setTimeout(r, 100));
  }
  get testsWays() {
    return this.testingWays;
  }
  /** Opens each of these ways with real traffic, checks and measures it, and says which is best (see runWayTest). */
  async testWays(ways, emit) {
    if (this.status.state !== "stopped") throw new Error("Disconnect first: the full test opens each way on your own internet");
    if (this.scanningWarp || this.sideWay) throw new Error("Bridge is already running another test");
    const tries = ways.map((hops) => ({ hops, state: "waiting" }));
    const test = { running: true, startedAt: Date.now(), tries };
    this.wayTest = test;
    this.wayTestStop = false;
    this.scanningWarp = true;
    this.testingWays = true;
    let ended = false;
    const stopped = () => ended || this.wayTestStop;
    const show = () => !ended && emit({ ...test, tries: tries.map((x) => ({ ...x })) });
    try {
      show();
      const account = this.ensureWarpAccount(stopped);
      const open2 = async (hop, o) => {
        if (hop.kind === "warp" && !o.through) await account;
        const opened2 = await this.openHop(hop, o, () => this.openWarpApart(o.cancelled, o.patient));
        return hop.kind === "firefox" ? { ...opened2, stop: async () => void (!ended && await opened2.stop()) } : opened2;
      };
      const run = runWayTest(test, { open: open2, name: (h) => this.hopName(h), log: (text, level) => !ended && this.log(text, level), show, stopped });
      await Promise.race([run, pauseUntil(Infinity, stopped).then(() => Promise.race([run, pauseUntil(3e3, () => false)]))]);
      run.catch(() => void 0);
    } finally {
      ended = true;
      for (const x of tries) if (["connecting", "measuring", "holding"].includes(x.state)) x.state = "waiting";
      test.running = false;
      test.step = void 0;
      test.finishedAt = Date.now();
      this.learnRelays(tries);
      await endTrees(this.warpChildren);
      await this.firefox.disconnect();
      this.scanningWarp = false;
      this.testingWays = false;
      (0, import_node_fs8.writeFileSync)((0, import_node_path5.join)(this.paths.dataDir, "way-test.json"), JSON.stringify(test));
      emit(test);
    }
    return test;
  }
  /** What the full test showed about relays: for each network, the best thing to reach it through. */
  learnRelays(tries) {
    for (const kind of ["psiphon", "lantern", "opera", "veepn", "onevpn", "vpngate", "tor", "warp"]) {
      const usable = relayOrder(kind);
      const worked = tries.flatMap((x) => {
        const relay = x.hops.length > 1 ? x.hops[0].kind : "none";
        return x.hops[x.hops.length - 1].kind === kind && x.state === "ok" && usable.includes(relay) ? [{ relay, score: wayScore(x) }] : [];
      });
      const best = worked.find((w) => w.relay === "none") ?? worked.sort((a, b) => b.score - a.score)[0];
      if (best) this.rememberRelay(kind, best.relay);
    }
  }
  /** Makes the WARP account, when there is none yet, for a WARP tunnel that isn't Free WARP's own connection. */
  async ensureWarpAccount(stopped) {
    (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
    if ((0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) return;
    await this.registerWarp(() => {
      if (stopped()) throw new Cancelled();
    }).catch((e) => this.log(e instanceof Error ? e.message : String(e), "warn"));
  }
  /** The WARP way that last opened apart, for opening it again (see openWarpApart). */
  apartWay;
  /**
   * Plain WARP for the full test or as a relay, opened the way connecting opens it: what is known to work on
   * this network goes first and by itself, and only then the ways Fastest tries, side by side. The first that
   * carries real traffic; one that only says it is connected is no use to what runs inside it. A `spare`
   * goes one by one, on a gateway of its own: a burst of tunnels beside the one in use gets both cut.
   * WireGuard starts a little later than the others unless it is what keeps working here: it wins nearly every race
   * and Iranian lines may then hold it back, which everything inside it feels.
   */
  async openWarpApart(stopped, patient = false, spare = false) {
    if (!this.paths.aether || !(0, import_node_fs8.existsSync)(this.paths.aether)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    await this.ensureWarpAccount(stopped);
    const net = await currentNetwork(this.paths.hello);
    const state = this.readWarpState();
    const methods = ["h2-hidden", "h2", "h3"];
    const all = this.readyMethods([...methods, "wireguard"]);
    const known = [this.apartWay, fastWay(state, net), knownWay(state, net, all)].filter((w, i, ways) => !!w && all.includes(w.method) && !this.isChoked(w) && ways.findIndex((x) => x?.peer === w.peer && x?.method === w.method) === i);
    let won;
    const started = [];
    const halt = () => !!won || stopped();
    const opts = { fresh: true, timeoutMs: patient ? WARP_ATTEMPT_MS : WARP_APART_MS, halt, onChild: (c) => started.push(c) };
    const attempts = [];
    const add = (launch2) => {
      const one = launch2.then((w) => this.proven(w, halt));
      one.catch(() => void 0);
      attempts.push(one);
      return one;
    };
    const watch = setInterval(() => {
      if (stopped() && !won) for (const c of started) c.kill();
    }, 300);
    try {
      if (spare) {
        const all2 = [
          ...methods.map((m) => async () => this.launchWarpApart(m, await freePort(), opts)),
          ...known.map((w) => async () => this.launchWarp(w.method, await freePort(), { ...opts, peer: w.peer, sni: w.name, style: w.style, timeoutMs: WARP_WAY_MS }))
        ];
        const first = this.apartWay?.method;
        const at = methods.findIndex((m) => m === first);
        if (at > 0) all2.unshift(...all2.splice(at, 1));
        for (const launch2 of all2) {
          if (halt()) break;
          won = await add(launch2()).catch(() => void 0);
        }
        if (!won) throw new Error("no second tunnel opened");
      }
      for (const w of won ? [] : known.slice(0, 2)) {
        const one = add(this.launchWarp(w.method, await freePort(), { ...opts, peer: w.peer, sni: w.name, style: w.style, timeoutMs: WARP_WAY_MS }));
        let ended = false;
        one.then((up2) => won ??= up2, () => void 0).finally(() => ended = true);
        await pauseUntil(WARP_HEAD_START_MS, () => ended || halt());
        if (halt()) break;
      }
      if (!halt()) for (const method2 of methods) add(this.launchWarpApart(method2, await freePort(), opts));
      if (!halt() && all.includes("wireguard")) add(pauseUntil(WARP_HEAD_START_MS, halt).then(async () => {
        if (halt()) throw new Cancelled();
        return this.launchWarpApart("wireguard", await freePort(), opts);
      }));
      won ??= await Promise.any(attempts);
    } catch (e) {
      const check = () => {
        if (stopped()) throw new Cancelled();
      };
      if (patient && !all.includes("wireguard") && !stopped()) won = await this.wireguardAtLast(this.ownWarpAccount, check, stopped, opts);
      if (!won) throw new Error(e instanceof AggregateError ? e.errors.map((x) => x instanceof Error ? x.message : x).join("; ") : String(e));
    } finally {
      clearInterval(watch);
      for (const c of started) if (c !== won?.child) void killProcess(c);
    }
    const up = won;
    const { child, port, method, peer, name, style } = up;
    if (peer && !spare) this.apartWay = { method, peer, name, style, at: Date.now() };
    return {
      port,
      via: warpLabel(method),
      child,
      stalled: () => !!up.stalled,
      stop: async () => {
        if (up.stalled && this.apartWay?.peer === peer) this.apartWay = void 0;
        this.warpChildren.delete(child);
        await killProcess(child);
      }
    };
  }
  /** The tunnels that have another standing by (see steady.ts): WARP wherever it carries another tunnel or runs inside one. */
  steady = /* @__PURE__ */ new Set();
  /** `open`'s tunnel on a port of its own that another tunnel of the same kind can take over, for as long as Bridge is connected. */
  async steadyTunnel(name, cancelled, open2, through) {
    const first = await open2(cancelled, false);
    const keep = (t) => {
      if (t.child) this.testChildren.delete(t.child);
      return t;
    };
    const tunnel = new SteadyTunnel(keep(first), {
      name,
      open: (halt, spare) => open2(halt, spare).then(keep),
      answers,
      // Inside another tunnel a second one would only take from the same connection.
      noSpare: !!through,
      carrier: async () => through ? answers(through, 5e3) : this.status.health?.internet?.ok !== false,
      inUse: () => this.status.state === "running",
      log: (text, level) => this.log(text, level)
    });
    const { port, via, stop } = await tunnel.start();
    this.steady.add(tunnel);
    return {
      port,
      via,
      stop: async () => {
        this.steady.delete(tunnel);
        await stop();
      }
    };
  }
  /** How Psiphon inside Firefox VPN went, for the status: undefined when it isn't chosen. */
  foxPsiphon;
  /**
   * Psiphon carried by Firefox VPN, without WARP: filtering sees neither Psiphon nor Cloudflare. Returns
   * its local SOCKS port, or undefined when it doesn't connect; Firefox VPN is then used alone.
   * `choice` is 'auto' or a country.
   */
  async psiphonInFirefox(choice, proxyPort, gen) {
    this.foxPsiphon = "failed";
    const alone = (why) => {
      this.log(`Firefox VPN: ${why}, so Bridge uses Firefox VPN alone`, "warn");
      return void 0;
    };
    const bin = this.paths.psiphon;
    if (!bin || !(0, import_node_fs8.existsSync)(bin) || !this.paths.aether || !(0, import_node_fs8.existsSync)(this.paths.aether)) return alone("Psiphon (psiphon-tunnel-core.exe) is missing; reinstall Bridge");
    (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
    const port = await freePort();
    this.log(`Firefox VPN: connecting Psiphon through it${choice === "auto" ? "" : `, asking for an exit in ${choice}`}`);
    this.progress("Connecting Psiphon through Firefox VPN");
    const child = this.spawnAether(psiphonArgs(port, proxyPort, (0, import_node_path5.join)(this.warpDir, "firefox-psiphon"), bin, choice === "auto" ? void 0 : choice), "psiphon");
    const alive = () => child.exitCode === null && child.signalCode === null;
    const deadline = Date.now() + PSIPHON_READY_MS;
    while (alive() && Date.now() < deadline) {
      this.checkCancelled(gen);
      const exit = await quickExit(port).catch(() => void 0);
      if (exit) {
        this.log(`Firefox VPN: Psiphon connected, exit ${exit} (local SOCKS ${port})`);
        this.foxPsiphon = "on";
        child.once("exit", (code) => this.status.state === "running" && this.warpChildren.has(child) && this.log(`Psiphon stopped unexpectedly (exit code ${code})`, "error"));
        return port;
      }
      await new Promise((r) => setTimeout(r, 1e3));
    }
    this.checkCancelled(gen);
    const ended = !alive();
    this.warpChildren.delete(child);
    await killProcess(child);
    return alone(ended ? "Psiphon could not start (see the [psiphon] lines above)" : `Psiphon didn't connect through it within ${PSIPHON_READY_MS / 1e3} s`);
  }
  async viaWarp(server, gen) {
    if (!server.warp?.peer) server = { ...server, warp: { ...server.warp, method: "auto" } };
    const choice = this.settings?.warpPsiphon;
    const fullSpeed = warpFullSpeedRegion(choice);
    if (fullSpeed) return this.viaWarpFullSpeed(server, gen, fullSpeed);
    if (choice === WARP_FIREFOX) return this.viaWarpAlone(server, gen, true);
    if (!choice || choice === "IR") return this.viaWarpChecked(server, gen, !choice);
    const bin = this.paths.psiphon;
    if (!bin || !(0, import_node_fs8.existsSync)(bin)) throw new Error("Psiphon (psiphon-tunnel-core.exe) not found; reinstall Bridge");
    this.psiphonChain = { bin, region: choice === "auto" ? void 0 : choice };
    let tunnel;
    try {
      const single = warpMethods(server.warp).filter((m) => !prefersForeignExit(m));
      tunnel = await this.viaWarpAlone(single.length ? server : { ...server, warp: { method: "auto" } }, gen);
    } finally {
      this.psiphonChain = void 0;
    }
    const won = this.wonWarp;
    const alive = () => !!won && won.child.exitCode === null && won.child.signalCode === null;
    const fastest = async (why) => {
      this.log(`Free WARP: ${why}, so Bridge connects with Fastest (WARP alone) instead`, "warn");
      if (alive()) return tunnel;
      this.checkCancelled(gen);
      return this.viaWarpAlone(server, gen);
    };
    const port = won?.psiphonPort;
    if (!port) return fastest("Psiphon did not start inside WARP");
    this.log(`Free WARP: connecting Psiphon through WARP${choice === "auto" ? "" : `, asking for an exit in ${choice}`}`);
    this.progress("Connecting Psiphon through WARP for an exit outside Iran");
    const deadline = Date.now() + PSIPHON_READY_MS;
    while (Date.now() < deadline) {
      this.checkCancelled(gen);
      if (!alive()) return fastest("Psiphon could not start, and the WARP core stopped with it (see the [warp] lines above)");
      const exit = await quickExit(port).catch(() => void 0);
      if (exit) {
        this.log(`Free WARP: Psiphon connected, exit ${exit} (local SOCKS ${port})`);
        if (this.wonWarp) this.wonWarp.exit = exit;
        return { ...tunnel, outbound: socksOutbound(port) };
      }
      await new Promise((r) => setTimeout(r, 2e3));
    }
    return fastest(`Psiphon didn't connect through WARP within ${PSIPHON_READY_MS / 1e3} s`);
  }
  /** Set while connecting with Psiphon inside WARP: every WARP attempt then carries it. */
  psiphonChain;
  /**
   * An exit in `region` at full speed: HTTP/3 alone, whose handshake Aether makes through Psiphon
   * there before moving the tunnel to this line (see WARP_FULL_SPEED). Where UDP is blocked or
   * Psiphon doesn't start, Bridge connects with Fastest instead, as with Psiphon inside WARP.
   */
  async viaWarpFullSpeed(server, gen, region, fallback = true) {
    const bin = this.paths.psiphon;
    if (!bin || !(0, import_node_fs8.existsSync)(bin)) throw new Error("Psiphon (psiphon-tunnel-core.exe) not found; reinstall Bridge");
    this.log(`Free WARP: exit in ${region} at full speed. Only the HTTP/3 handshake goes through Psiphon in ${region}; then the tunnel moves to your own line`);
    this.handoff = { bin, region };
    try {
      return await this.viaWarpAlone({ ...server, warp: { ...server.warp, method: "h3", peer: void 0 } }, gen);
    } catch (e) {
      if (e instanceof Cancelled || !fallback) throw e;
      this.checkCancelled(gen);
      this.log(`Free WARP: no exit in ${region} at full speed on this network now (${e instanceof Error ? e.message : e}), so Bridge connects with Fastest (WARP alone) instead`, "warn");
      this.progress("Connecting with Fastest instead");
    } finally {
      this.handoff = void 0;
    }
    return this.viaWarpAlone(server, gen);
  }
  /**
   * Free WARP with no country: WARP alone, as long as a real request gets through it. WARP can connect and
   * still carry nothing (the filter lets its handshake through and then chokes it), so then Bridge tries
   * Germany at full speed (Fastest only), then WARP through the other free ways, as Psiphon or Opera picked
   * alone do (see openRelayed). When WARP alone went silent twice lately (see relayDied) Germany goes first,
   * but WARP alone still gets its turn before the other ways. Firefox VPN only when chosen under Location.
   */
  async viaWarpChecked(server, gen, fastest) {
    const recent = this.warpOwnDeaths.filter((t) => Date.now() - t < WARP_OWN_DEAD_MS);
    const cut = recent.length >= WARP_OWN_DEATHS;
    const region = WARP_FULL_SPEED_REGIONS[0];
    const own = async () => {
      try {
        const tunnel = await this.viaWarpAlone(server, gen);
        if (this.wonWarp?.proven || await this.carries(this.wonWarp?.port, "WARP")) return tunnel;
        this.log("Free WARP: WARP connected, but nothing got through it", "warn");
        await this.dropWonWarp();
      } catch (e) {
        if (e instanceof Cancelled) throw e;
        this.log(`Free WARP: WARP didn't connect on your own internet (${e instanceof Error ? e.message : e})`, "warn");
      }
      return void 0;
    };
    const germany = async () => {
      this.progress(cut ? `Connecting with an exit in ${region} at full speed` : "WARP isn't carrying traffic; trying Germany at full speed");
      this.handoffMs = WARP_HANDOFF_STANDIN_MS;
      try {
        const tunnel = await this.viaWarpFullSpeed(server, gen, region, false);
        if (this.wonWarp?.proven || await this.carries(this.wonWarp?.port, `the exit in ${region}`)) return tunnel;
        this.log(`Free WARP: the exit in ${region} connected, but nothing got through it`, "warn");
        await this.dropWonWarp();
      } catch (e) {
        if (e instanceof Cancelled) throw e;
        this.log(`Free WARP: no exit in ${region} at full speed within ${WARP_HANDOFF_STANDIN_MS / 1e3} s (${e instanceof Error ? e.message : e})`, "warn");
      } finally {
        this.handoffMs = void 0;
      }
      return void 0;
    };
    if (cut) this.log(`Free WARP: WARP on your own internet stopped carrying traffic ${recent.length} times in the last ${WARP_OWN_DEAD_MS / 6e4} minutes, so ${fastest ? `an exit in ${region} at full speed goes first, then WARP alone` : "WARP alone goes once more"}, then WARP through another free way`, "warn");
    for (const step of fastest ? cut ? [germany, own] : [own, germany] : [own]) {
      const tunnel = await step();
      this.checkCancelled(gen);
      if (tunnel) return tunnel;
    }
    this.log("Free WARP: trying WARP through another free way", "warn");
    const cancelled = () => this.status.state !== "starting" || gen !== this.startGen;
    const won = await this.openRelayed({ kind: "warp" }, cancelled, ["none"]);
    this.checkCancelled(gen);
    this.warpRelayed = won;
    return { ...server, outbound: socksOutbound(won.opened.port) };
  }
  /**
   * A real request through this local port gets an answer within WARP_CARRY_MS: Google's and Cloudflare's
   * at once, again and again, and either one is enough. A tunnel on a slow line may take a while for its
   * first one; only a tunnel that answers neither in all that time is given up, and the log says so.
   */
  async carries(port, what) {
    if (!port) return false;
    if (await answers(port, WARP_CARRY_MS)) return true;
    this.log(`Free WARP: neither www.google.com nor www.cloudflare.com answered through ${what} in ${WARP_CARRY_MS / 1e3} s`, "warn");
    return false;
  }
  /** Stops the WARP tunnel that connected but carries nothing, so the next try starts clean. */
  async dropWonWarp() {
    const won = this.wonWarp;
    if (!won) return;
    this.wonWarp = void 0;
    this.warpChildren.delete(won.child);
    await killProcess(won.child);
  }
  /** When Free WARP on the computer's own line went silent while connected (see relayDied). */
  warpOwnDeaths = [];
  /** Free WARP inside another free way, when the own line didn't carry it. */
  warpRelayed;
  /** Set while connecting with a full-speed exit abroad: the HTTP/3 attempt then carries it. */
  handoff;
  /** How long that attempt may take, when not the usual WARP_HANDOFF_MS. */
  handoffMs;
  /** Firefox VPN's local SOCKS port while Free WARP uses it, or is connecting it. */
  warpFirefox;
  firefoxFailedAt = 0;
  /** When a tunnel that only started through Firefox VPN was cut soon after connecting: the next runs inside it. */
  startCutAt = 0;
  get firefoxUsable() {
    return this.firefox.installed && !!this.hasFirefox?.() && Date.now() - this.firefoxFailedAt >= WARP_FIREFOX_REST_MS;
  }
  /**
   * Connects Firefox VPN for Free WARP and returns its local SOCKS port, or undefined when the user
   * doesn't have it, isn't signed in, or it doesn't connect. Kept on until leaveFirefox.
   */
  async firefoxForWarp(cancelled) {
    const open2 = this.warpFirefox;
    if (open2) {
      const port2 = await open2;
      if (port2 !== void 0 && await quickPing(port2, 6e3) !== void 0) return port2;
      if (this.warpFirefox === open2) this.warpFirefox = void 0;
      if (cancelled()) return void 0;
    }
    if (!this.firefoxUsable) return void 0;
    const run = this.connectFirefoxForWarp(cancelled);
    this.warpFirefox = run;
    const port = await run;
    if (port === void 0 && this.warpFirefox === run) this.leaveFirefox();
    return port;
  }
  async connectFirefoxForWarp(cancelled) {
    for (const country of [WARP_FIREFOX_COUNTRY, void 0]) {
      try {
        this.log(`Free WARP: connecting Firefox VPN${country ? ` in ${country}` : " in the recommended location"} to go through it`);
        const port = await this.firefox.connect(country, async (p) => await quickPing(p, 6e3) !== void 0, cancelled, WARP_FIREFOX_CONNECT_MS);
        this.log(`Free WARP: Firefox VPN is connected (local SOCKS ${port})`);
        return port;
      } catch (e) {
        if (cancelled()) return void 0;
        const why = e instanceof Error ? e.message : String(e);
        this.log(`Free WARP: can't go through Firefox VPN: ${why}`, "warn");
        if (why === FIREFOX_SIGN_IN) break;
      }
    }
    this.firefoxFailedAt = Date.now();
    return void 0;
  }
  /** Turns Firefox VPN off once no WARP tunnel needs it. */
  leaveFirefox() {
    if (!this.warpFirefox) return;
    this.warpFirefox = void 0;
    void this.firefox.disconnect();
  }
  leaveFirefoxIfUnused() {
    if (!this.wonWarp?.firefox && !this.spareWarp?.firefox && this.warpSlots?.spare === void 0) this.leaveFirefox();
  }
  /** One way through Firefox VPN after the other, on a fixed local port. */
  async launchWarpFirefox(port, uses, opts) {
    const halted = () => !!opts.halt?.();
    const proxy = await this.firefoxForWarp(halted);
    if (halted()) throw new Cancelled();
    if (!proxy) throw new Error("Firefox VPN did not connect");
    let last;
    for (const use of uses) {
      for (const peer of use === "start" ? WARP_FIREFOX_PEERS : [takeGateway(this.gatewaysUsed), takeGateway(this.gatewaysUsed)]) {
        try {
          return await this.launchWarp(use === "start" ? "h3" : "h2", port, { ...opts, peer, timeoutMs: WARP_FIREFOX_TUNNEL_MS, firefox: { use, port: proxy } }).then((w) => this.proven(w, halted));
        } catch (e) {
          if (halted()) throw e;
          last = e;
        }
      }
    }
    throw last;
  }
  /**
   * WARP through Firefox VPN, so the firewall never sees WARP's handshake or its server name. A tunnel
   * that only starts there (HTTP/3) is as fast as plain WARP and uses hardly any of the Mozilla
   * account's monthly data, so it gets the first word; where UDP is blocked the whole tunnel runs inside.
   * Only when the user chose it under Location: plain Free WARP never goes through Firefox VPN.
   */
  async raceWarpFirefox(account, halt) {
    const uses = Date.now() - this.startCutAt < WARP_CUTS_WINDOW_MS ? ["all"] : ["start", "all"];
    if (uses.length === 1) return this.launchWarpFirefox(await freePort(), uses, { account, halt });
    if (!await this.firefoxForWarp(halt)) throw new Error("Firefox VPN did not connect");
    let done = false;
    const opts = { account, halt: () => done || halt() };
    const proxy = await this.warpFirefox;
    const starts = WARP_FIREFOX_PEERS.map(async (peer) => this.launchWarp("h3", await freePort(), { ...opts, peer, timeoutMs: WARP_FIREFOX_TUNNEL_MS, firefox: { use: "start", port: proxy } }).then((w) => this.proven(w, opts.halt)));
    const inside = freePort().then((port) => this.launchWarpFirefox(port, ["all"], opts));
    inside.catch(() => void 0);
    try {
      return await Promise.any(starts).catch((e) => {
        if (!halt()) this.log(`Free WARP: starting through Firefox VPN didn't work here (${e.errors.map((x) => x instanceof Error ? x.message : x).join("; ")}), so the whole tunnel goes through it`);
        return inside;
      });
    } finally {
      done = true;
    }
  }
  /** `viaFirefox`: go through Firefox VPN without trying the other ways first. */
  async viaWarpAlone(server, gen, viaFirefox = false) {
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
    const shared = !!server.warp?.shared;
    const account = shared ? this.sharedWarpAccount(server) : this.ownWarpAccount;
    if (!shared && !(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) await this.registerWarp(() => this.checkCancelled(gen));
    const methods = this.readyMethods(warpMethods(server.warp), shared);
    const peer = server.warp?.peer;
    let winner;
    if (viaFirefox) {
      this.firefoxFailedAt = 0;
      this.log("Free WARP: going through Firefox VPN, as chosen under Location");
      this.progress("Connecting WARP through Firefox VPN");
      winner = await this.raceWarpFirefox(account, () => this.status.state !== "starting" || gen !== this.startGen).catch((e) => {
        this.checkCancelled(gen);
        this.log(`Free WARP: no way through Firefox VPN now (${e instanceof Error ? e.message : e}), so Bridge tries the other ways`, "warn");
        this.progress("Firefox VPN didn't work; looking for another way");
        this.firefoxFailedAt = Date.now();
        return void 0;
      });
      this.checkCancelled(gen);
    }
    if (!winner && peer && methods.length === 1) {
      this.log(`Free WARP: connecting with ${warpLabel(methods[0])} on the saved gateway ${peer}`);
      this.progress("Connecting to the saved WARP config");
      winner = await this.launchWarp(methods[0], await freePort(), { peer, timeoutMs: WARP_PEER_MS, account }).catch((e) => {
        this.checkCancelled(gen);
        this.log(`Free WARP: the saved gateway didn't answer (${e instanceof Error ? e.message : e}); scanning for another`, "warn");
        this.progress("The saved config didn't answer; looking for another way");
        return void 0;
      });
      this.checkCancelled(gen);
    }
    const own = !shared && !peer && !this.handoff;
    const net = own ? await currentNetwork(this.paths.hello) : void 0;
    this.checkCancelled(gen);
    const halt = () => this.status.state !== "starting" || gen !== this.startGen;
    const fast = own ? fastWay(this.readWarpState(), net) : void 0;
    if (fast && !winner && !this.isChoked(fast)) {
      this.log(`Free WARP: connecting the fastest way the speed finder found, ${warpLabel(fast.method)}${showsServerName(fast.method) ? ` with ${fast.name}` : ""} via ${fast.peer}`);
      this.progress("Connecting the fastest way the speed finder found");
      winner = await this.launchWarp(fast.method, await freePort(), { peer: fast.peer, timeoutMs: WARP_PEER_MS, account, sni: fast.name }).then((w) => this.proven(w, halt)).catch((e) => {
        this.checkCancelled(gen);
        if (this.isChoked(fast)) return void 0;
        const state = this.readWarpState();
        this.writeWarpState({ ...state, fast: void 0 });
        this.log(`Free WARP: the speed finder's way didn't answer (${e instanceof Error ? e.message : e}); racing every way, and from now on too. Run the speed finder again to find a new one.`, "warn");
        this.progress("The fastest way didn't answer; looking for another");
        return void 0;
      });
      this.checkCancelled(gen);
    }
    const known = own && !winner ? knownWay(this.readWarpState(), net, methods) : void 0;
    if (known && !(fast && fast.peer === known.peer)) {
      this.log(`Free WARP: connecting the way that last worked on this network, ${warpLabel(known.method)}${showsServerName(known.method) ? ` with ${known.name}` : ""} via ${known.peer}`);
      this.progress("Connecting the way that worked last time on this network");
      winner = await this.launchWarp(known.method, await freePort(), { peer: known.peer, timeoutMs: WARP_WAY_MS, account, sni: known.name, style: known.style, halt }).then((w) => this.proven(w, halt)).catch((e) => {
        this.checkCancelled(gen);
        this.writeWarpState(forgetWay(this.readWarpState(), net));
        this.log(`Free WARP: that way didn't answer this time (${e instanceof Error ? e.message : e}); racing every way`, "warn");
        this.progress("Last time's way didn't answer; looking for another");
        return void 0;
      });
      this.checkCancelled(gen);
    }
    if (!winner) {
      const race = shared && !this.handoff ? this.readyMethods(warpMethods({ method: "auto" }), true) : methods;
      try {
        winner = await this.raceWarpMethods(race, gen, account, halt);
      } catch (e) {
        if (shared || this.handoff || race.length < 2 || race.includes("wireguard") || halt()) throw e;
        winner = await this.wireguardAtLast(account, () => this.checkCancelled(gen), halt);
        if (!winner) throw e;
      }
    }
    if (peer && !winner.firefox && winner.peer && winner.peer !== peer) this.onWarpPeer?.(server.id, winner.peer, winner.method);
    const won = winner;
    const losers = [...this.warpChildren].filter((c) => c !== won.child);
    for (const c of losers) this.warpChildren.delete(c);
    await Promise.all(losers.map((c) => killProcess(c)));
    this.checkCancelled(gen);
    this.watchWarp(won);
    won.inUseAt = Date.now();
    this.wonWarp = won;
    this.leaveFirefoxIfUnused();
    this.log(`Free WARP connected with ${warpLabel(won.method)}${won.exit ? `, exit ${won.exit}` : ""}${won.peer ? ` via ${won.peer}` : ""}${won.firefox ? won.firefox === "start" ? ", started through Firefox VPN" : ", all of it through Firefox VPN" : won.method === "h2-hidden" ? ", server name hidden" : won.sni ? `, server name ${won.sni}` : ""} (local SOCKS ${won.port})`);
    if (won.exit === "IR") {
      this.log(
        "Free WARP: Cloudflare registers this exit address in Iran. Filtering is still bypassed (the traffic leaves abroad), but sites that block Iranian users may refuse. If one does, choose another country under Location on the Free WARP card.",
        "warn"
      );
    }
    return { ...server, outbound: socksOutbound(won.port) };
  }
  /**
   * A few seconds after connecting through Firefox VPN, measures every location again (the core can
   * only do that through its tunnel) and sends the result to the window; the pings are kept for
   * the next time (see FirefoxVpn.withSavedPings).
   */
  pingFirefoxSoon(gen) {
    setTimeout(() => {
      if (this.status.state !== "running" || gen !== this.startGen) return;
      void this.pingFirefox(false).catch(() => void 0);
    }, FIREFOX_PING_AFTER_MS);
  }
  /**
   * Measures every Firefox VPN location, connected or not (see FirefoxVpn.pingLocations), and
   * sends the window that it started and the result.
   */
  pingFirefox(fresh) {
    const joining = this.firefox.pinging;
    const run = this.firefox.pingLocations(fresh);
    if (!joining) {
      this.log(`Firefox VPN: measuring the ping of every location${this.status.state === "stopped" ? " (without connecting)" : ""}`);
      void this.firefox.info().then(
        (info) => this.emit("firefoxInfo", info),
        () => void 0
      );
      void run.then(
        (info) => {
          const measured = info.locations.filter((l) => l.pingMs !== void 0 && l.pingMs >= 0).length;
          this.log(`Firefox VPN: ${measured} of ${info.locations.length} locations answered`);
          this.emit("firefoxInfo", info);
        },
        (e) => {
          this.log(`Firefox VPN: could not measure the locations (${e instanceof Error ? e.message : e})`, "warn");
          void this.firefox.info().then(
            (info) => this.emit("firefoxInfo", info),
            () => void 0
          );
        }
      );
    }
    return run;
  }
  /** Opening the Firefox VPN card measures the locations by itself, without connecting, when the last measurement is old. */
  async pingFirefoxIfOld() {
    if (await this.firefox.wantsPing().catch(() => false)) void this.pingFirefox(false).catch(() => void 0);
  }
  /** When the tunnel in use goes away by itself (not one that another took over from), the spare takes over, or else Bridge disconnects. */
  watchWarp(won) {
    won.child.once("exit", async (code) => {
      if (this.spareWarp === won) return this.dropSpare("its program stopped", false);
      if (this.status.state !== "running" || this.wonWarp !== won) return;
      this.log(`WARP core stopped unexpectedly (exit code ${code})`, "error");
      if (await this.moveToSpare("its program stopped", false) || this.status.state !== "running" || this.wonWarp !== won) return;
      void this.stop().then(() => this.setStatus({ state: "stopped", error: "WARP core stopped unexpectedly, see Logs" }));
    });
  }
  /**
   * Moves Free WARP to another tunnel while staying connected: a new one, on another gateway and with
   * the server name `name` if it shows one, starts on a spare port the running config already has
   * (see WarpSlots). Only connections that went through the old tunnel are closed; the adapter and
   * everything else stay as they are. If it doesn't work, Bridge's health check connects again.
   */
  async swapWarp(old, name) {
    const slots = this.warpSlots;
    if (!slots || slots.racing || !old.swappable || this.swappingWarp || this.status.state !== "running") return;
    this.swappingWarp = true;
    const gen = this.startGen;
    const to = slots.ports.findIndex((_, i) => i !== slots.active && i !== slots.spare);
    const where2 = old.method === "h2-hidden" || old.firefox ? "another gateway" : `the server name ${name}`;
    const halt = () => this.status.state !== "running" || gen !== this.startGen || this.wonWarp !== old;
    try {
      this.log(`Free WARP: moving to ${where2} without disconnecting`);
      const opts = { sni: name, account: old.account, timeoutMs: SPARE_CONNECT_MS, halt };
      const w = old.firefox ? await this.launchWarpFirefox(slots.ports[to], old.firefox === "start" ? ["start", "all"] : ["all"], opts) : await this.launchWarpApart(old.method, slots.ports[to], opts).then((x) => this.proven(x, halt));
      if (halt()) {
        this.warpChildren.delete(w.child);
        await killProcess(w.child);
        return;
      }
      this.watchWarp(w);
      await this.useWarpTunnel(w, old, to);
    } catch (e) {
      this.log(`Free WARP: could not move to ${where2} without disconnecting (${e instanceof Error ? e.message : e}); if the tunnel stays down, Bridge connects again`, "warn");
    } finally {
      this.swappingWarp = false;
    }
    void this.keepSniReserve();
  }
  /** Puts apps on the tunnel `w`, which is up on slot `to`, and ends the one they were on. */
  async useWarpTunnel(w, old, to) {
    const slots = this.warpSlots;
    const api = this.api;
    if (!slots || !api) throw new Error("not connected");
    await clashPut(api, "/proxies/proxy", { name: slots.tags[to] });
    slots.active = to;
    w.inUseAt = Date.now();
    w.exit ??= old.exit;
    this.wonWarp = w;
    this.failingSince = void 0;
    this.warpChildren.delete(old.child);
    await killProcess(old.child);
    this.log(`Free WARP: now on ${warpLabel(w.method)}${w.sni ? ` with ${w.sni}` : ""}${w.peer ? ` via ${w.peer}` : ""}${firefoxNote(w)} (local SOCKS ${w.port}); the VPN stayed connected`);
    if (w.firefox !== old.firefox) this.setStatus({ ...this.status, warpFirefox: w.firefox, exit: void 0, switchedAt: Date.now() });
    this.leaveFirefoxIfUnused();
    void this.checkHealth();
    if (!this.spareWarp) this.planSpare(SPARE_AFTER_MS);
  }
  /** Free WARP's local ports in the running config, for swapWarp and the spare tunnel. */
  warpSlots;
  swappingWarp = false;
  /** True while Free WARP moves to another tunnel; reconnecting then would only get in its way. */
  get warpSwapping() {
    return this.swappingWarp;
  }
  /** A second tunnel kept up while connected, that apps move to the moment the one in use fails. */
  spareWarp;
  /** What the Free WARP server in use is set to. */
  warpOptions;
  spareTimer;
  spareFails = 0;
  /** When tunnels of each method were cut soon after connecting (see steadyFirst). */
  methodCuts = /* @__PURE__ */ new Map();
  /** Spares cut in a row soon after they connected. */
  spareCuts = 0;
  /** True while the tunnel in use has failed and another is being started for it: connecting all over would only take longer. */
  get warpRescuing() {
    if ([...this.steady].some((t) => t.rescuing)) return true;
    return this.failingSince !== void 0 && this.warpSlots?.spare !== void 0 && !this.spareWarp && Date.now() - this.failingSince < WARP_RESCUE_MS;
  }
  /** Since when the tunnel in use has missed every health check. */
  failingSince;
  planSpare(ms) {
    clearTimeout(this.spareTimer);
    this.spareTimer = setTimeout(() => void this.tendSpare().catch((e) => this.log(`Free WARP: spare tunnel: ${e instanceof Error ? e.message : e}`, "warn")), ms);
  }
  /** Waits longer after each failure in a row. */
  planSpareLater() {
    this.planSpare(Math.min(SPARE_CHECK_MS * 2 ** this.spareFails++, SPARE_WAIT_MAX_MS));
  }
  dropSpare(why, blame = true) {
    const spare = this.spareWarp;
    if (!spare) return;
    this.spareWarp = void 0;
    if (this.warpSlots) this.warpSlots.spare = void 0;
    this.warpChildren.delete(spare.child);
    void killProcess(spare.child);
    if (this.status.state !== "running") return;
    if (blame) this.blameWarpWay(spare);
    this.leaveFirefoxIfUnused();
    if (Date.now() - spare.wonAt >= WARP_EARLY_DEATH_MS) this.spareCuts = 0;
    const wait = Math.min(SPARE_AGAIN_MS * 2 ** this.spareCuts++, SPARE_CHECK_MS);
    this.log(`Free WARP: the spare tunnel is gone (${why}); Bridge opens another in ${wait / 1e3} s`);
    this.planSpare(wait);
  }
  /** Checks the spare tunnel, or opens one when there is none. */
  async tendSpare() {
    const won = this.wonWarp;
    const slots = this.warpSlots;
    if (!won?.swappable || !slots || this.status.state !== "running" || prefersForeignExit(won.method)) return;
    const spare = this.spareWarp;
    if (spare) {
      const up = await quickPing(spare.port) ?? await quickPing(spare.port);
      if (this.spareWarp !== spare) return;
      if (up === void 0 && this.status.health?.internet?.ok !== false) return this.dropSpare("it doesn't answer");
      if (up !== void 0) {
        this.spareFails = 0;
        void this.keepSniReserve();
      }
      return this.planSpare(SPARE_CHECK_MS);
    }
    if (slots.spare !== void 0) return;
    const urgent = this.failingSince !== void 0;
    if (this.swappingWarp || this.status.health?.internet?.ok === false) return this.planSpare(urgent ? SPARE_AGAIN_MS : SPARE_CHECK_MS);
    const gen = this.startGen;
    const free = slots.ports.map((_, i) => i).filter((i) => i !== slots.active);
    slots.spare = free[0];
    const halt = () => this.status.state !== "running" || gen !== this.startGen || !this.wonWarp || this.warpSlots !== slots;
    const state = this.readWarpState();
    const allowed = this.readyMethods(warpMethods(this.warpOptions), won.account.verify);
    const used = won.firefox ? "h2" : won.method;
    const usual = spareMethods(used, allowed);
    if (this.spareFails >= 2) usual.reverse();
    const every = urgent || usual.every((m) => cutOften(m, this.methodCuts));
    const ways = steadyFirst(every ? rescueMethods(used, allowed) : usual, this.methodCuts);
    if (this.settings?.warpPsiphon === WARP_FIREFOX && (this.firefoxUsable || this.warpFirefox)) {
      ways.unshift(...["start", "all"].filter((use) => use !== won.firefox && !(use === "start" && Date.now() - this.startCutAt < WARP_CUTS_WINDOW_MS)));
    }
    let done = false;
    const open2 = async (slot, these) => {
      const started = [];
      const stopped = () => done || halt();
      for (const way of these) {
        if (stopped()) break;
        const use = way === "start" || way === "all" ? way : void 0;
        const method = use ? "h2" : way;
        const name = method === "h2-hidden" || state.sniChosen || !won.sni ? won.name : nextMasqueSni(won.sni, state);
        const opts = { sni: name, account: won.account, timeoutMs: urgent ? SPARE_RESCUE_MS : SPARE_CONNECT_MS, halt: stopped, onChild: (c) => (started.push(c), stopped() && c.kill()) };
        losers.push(() => started.filter((c) => c.exitCode === null && c.signalCode === null));
        const w = await (use ? this.launchWarpFirefox(slots.ports[slot], [use], opts) : this.launchWarpApart(method, slots.ports[slot], opts).then((x) => this.proven(x, stopped))).catch((e) => {
          if (!stopped()) this.log(`Free WARP: no ${urgent ? "other" : "spare"} tunnel yet: ${e instanceof Error ? e.message : e}`);
          return void 0;
        });
        if (w) return { w, slot };
      }
      throw new Error("no way through");
    };
    const losers = [];
    const race = urgent && ways.length > 1 && free.length > 1;
    if (race) slots.racing = true;
    const runs = race ? [open2(free[0], ways.slice(0, 1)), open2(free[1], ways.slice(1))] : [open2(free[0], ways)];
    const first = await Promise.any(runs).catch(() => void 0);
    done = true;
    const stop = new Set(losers.flatMap((l) => l()).filter((c) => halt() || c !== first?.w.child));
    for (const c of stop) this.warpChildren.delete(c);
    await Promise.all([...stop].map((c) => killProcess(c)));
    if (race) slots.racing = false;
    if (halt()) return;
    if (first) {
      const { w } = first;
      slots.spare = first.slot;
      this.spareWarp = w;
      this.watchWarp(w);
      this.log(`Free WARP: a spare tunnel is ready (${warpLabel(w.method)}${w.sni ? ` with ${w.sni}` : ""}${w.peer ? ` via ${w.peer}` : ""}${firefoxNote(w)}); if this one is cut, apps move to it at once`);
      this.planSpare(SPARE_FIRST_CHECK_MS);
      if (this.failingSince !== void 0) void this.tunnelFailing();
      return;
    }
    slots.spare = void 0;
    this.leaveFirefoxIfUnused();
    this.planSpareLater();
    void this.keepSniReserve();
  }
  /** Moves apps to the spare tunnel, if there is one and it still carries traffic. `blame`: the network did it (see blameWarpWay). */
  async moveToSpare(why, blame = true) {
    const old = this.wonWarp;
    const spare = this.spareWarp;
    const slots = this.warpSlots;
    if (!old || !spare || slots?.spare === void 0 || this.swappingWarp || this.status.state !== "running") return false;
    this.swappingWarp = true;
    try {
      const up = await quickPing(spare.port, 4e3);
      if (this.spareWarp !== spare || this.wonWarp !== old || this.status.state !== "running") return false;
      if (up === void 0) return false;
      this.log(`Free WARP: ${why}, so apps move to the spare tunnel`, "warn");
      const to = slots.spare;
      this.spareWarp = void 0;
      slots.spare = void 0;
      if (blame) this.blameWarpWay(old);
      await this.useWarpTunnel(spare, old, to);
      return true;
    } catch (e) {
      this.log(`Free WARP: could not move to the spare tunnel (${e instanceof Error ? e.message : e})`, "warn");
      return false;
    } finally {
      this.swappingWarp = false;
    }
  }
  /** Aether says a tunnel's traffic is dropped; `often` once it has several times in a short while. */
  async warpStalled(won, often) {
    if (won === this.spareWarp) return this.dropSpare("its traffic is dropped");
    if (won === this.wonWarp && await this.moveToSpare("the tunnel's traffic is dropped")) return;
    if (won === this.wonWarp && this.warpSlots && this.warpSlots.spare === void 0 && !this.swappingWarp) {
      this.failingSince ??= Date.now();
      this.planSpare(0);
    }
    if (!often || this.wonWarp && this.wonWarp !== won) return;
    const next = won.sni ? this.switchMasqueSni(won.sni) : won.name;
    if (!won.sni) this.blameWarpWay(won);
    if (next && this.wonWarp === won) void this.swapWarp(won, next);
  }
  /** A tunnel that died soon after connecting: its server name, or its way of hiding it, gives way to the next. */
  blameWarpWay(won) {
    if (nameCutTunnel(won)) this.switchMasqueSni(won.sni);
    if (won.method === "h2-hidden" && Date.now() - won.wonAt < WARP_EARLY_DEATH_MS) this.writeWarpState({ ...this.readWarpState(), helloStyle: won.style === 0 ? 1 : 0 });
    if (Date.now() - won.wonAt >= WARP_EARLY_DEATH_MS) return;
    if (!won.firefox) this.methodCuts.set(won.method, [...(this.methodCuts.get(won.method) ?? []).slice(-4), Date.now()]);
    if (won.firefox === "start") this.startCutAt = Date.now();
    const state = this.readWarpState();
    const net = Object.entries(state.networks ?? {}).find(([, way]) => way.method === won.method && way.peer === won.peer)?.[0];
    if (net) this.writeWarpState(forgetWay(state, net));
  }
  /** Once the tunnel in use has lasted, its way is the first to try next time on this network. */
  async rememberWarpWay() {
    const won = this.wonWarp;
    if (won?.firefox) return;
    if (!won?.inUseAt || won.remembered || won.indirect || won.account.verify || !won.peer || prefersForeignExit(won.method) || Date.now() - won.inUseAt < WARP_WAY_PROVEN_MS) return;
    won.remembered = true;
    const net = await currentNetwork(this.paths.hello);
    if (!net || this.wonWarp !== won) return;
    const state = this.readWarpState();
    this.writeWarpState({ ...rememberWay(state, net, { method: won.method, peer: won.peer, name: won.name, style: won.style, at: Date.now() }), ...won.style !== void 0 ? { helloStyle: won.style } : {} });
    this.log(`Free WARP: ${warpLabel(won.method)} via ${won.peer}${firefoxNote(won)} keeps working here, so Bridge starts with it next time on this network`);
  }
  /** When the background name search last ran. */
  sniSearchAt = 0;
  /**
   * When few clean names are left (SNI_RESERVE), runs the SNI finder in the background, at most every
   * SNI_SEARCH_EVERY_MS, while the VPN stays connected. If the tunnel in use has a name that was
   * cut, it then moves to the best name found.
   */
  async keepSniReserve() {
    if ([this.wonWarp, this.spareWarp].some((w) => w && !showsServerName(w.method))) return;
    const state = this.readWarpState();
    const left = cleanMasqueSnis(state);
    if (left.length > SNI_RESERVE || this.scanningWarp || this.status.state !== "running" || this.failingSince !== void 0) return;
    if (Date.now() - this.sniSearchAt < SNI_SEARCH_EVERY_MS) return;
    this.sniSearchAt = Date.now();
    this.log(`Free WARP: ${left.length ? `only ${left.join(", ")} is left` : "every server name was cut"}, so Bridge looks for new names in the background; the VPN stays connected`);
    const d = await this.diagnoseWarp(void 0, (x) => this.emit("warpDiagnosis", x), true, true).catch(() => void 0);
    if (d?.hopeless) this.sniSearchAt = Date.now() + SNI_HOPELESS_WAIT_MS - SNI_SEARCH_EVERY_MS;
    const won = this.wonWarp;
    if (!d || d.error || !won?.sni || this.status.state !== "running") return;
    const now = this.readWarpState();
    const best = masqueSni(now);
    if (best !== won.sni && sniRecentlyCut(now, won.sni)) void this.swapWarp(won, best);
  }
  /**
   * After Free WARP found no way through, the SNI finder runs by itself on the user's own network
   * (not again within a few minutes). True when it found at least one name that carried a tunnel.
   */
  async findWarpNamesAfterFailure() {
    if (this.scanningWarp || this.status.state !== "stopped") return false;
    if (Date.now() - this.sniSearchAt < SNI_AFTER_FAILURE_MS) return false;
    this.sniSearchAt = Date.now();
    this.log("Free WARP could not connect, so Bridge looks for server names that get through on your network (Tools, SNI finder)");
    const d = await this.diagnoseWarp(void 0, (x) => this.emit("warpDiagnosis", x), true, true).catch(() => void 0);
    return !!d && !d.error && (d.names.some((n) => n.state === "works") || d.checks.some((c) => c.id === "hidden" && c.state === "ok"));
  }
  /** Races `methods` (each on its own port) and returns the winner; see raceWarp. */
  async raceWarpMethods(methods, gen, account = this.ownWarpAccount, halt = () => this.status.state !== "starting" || gen !== this.startGen) {
    this.log(`Free WARP: looking for a way through (${methods.map(warpLabel).join(", ")})`);
    this.progress(this.handoff ? this.handoffMs ? `Connecting with an exit in ${this.handoff.region} at full speed` : `Starting Psiphon in ${this.handoff.region} for the handshake (up to three minutes)` : methods.length > 1 ? `Finding a way through your network (trying ${methods.length} at once)` : `Connecting with ${warpLabel(methods[0])}`);
    const attempts = await Promise.all(methods.map(async (method) => ({ method, port: await freePort() })));
    const state = this.readWarpState();
    const prefer = methods.length < 2 ? void 0 : methods.find(prefersForeignExit) ?? methods.find((m) => m === "h3");
    const foreign = !!prefer && prefersForeignExit(prefer);
    const wait = !!prefer && (foreign ? waitForGool(state) : waitForH3(state));
    if (prefer && !wait) this.log(`Free WARP: ${foreign ? "Gool" : "HTTP/3 or WireGuard"} didn't get through recently, so Bridge takes the first way that works (it gets waited for again after ${GOOL_RETRY_MS / 36e5} h)`);
    let winner;
    try {
      winner = await this.raceWarp(attempts, wait ? prefer : void 0, account, halt);
    } catch (e) {
      this.checkCancelled(gen);
      const reasons = e instanceof AggregateError ? e.errors.map((x) => x instanceof Error ? x.message : String(x)) : [String(e)];
      throw new Error(`${WARP_NO_WAY} ${reasons.join("; ")}`);
    }
    const missedKey = foreign ? "goolMissedAt" : "h3MissedAt";
    if (prefer && (foreign ? prefersForeignExit(winner.method) : FAST_WARP_METHODS.includes(winner.method))) this.writeWarpState({ ...state, [missedKey]: void 0 });
    else if (wait) this.writeWarpState({ ...state, [missedKey]: Date.now() });
    return winner;
  }
  /**
   * "Find configs": runs every method at once on the real network (Bridge must be disconnected)
   * and keeps each one that carries traffic, with the gateway it used and its measured speed.
   * Then it looks for further gateways on the methods that work, so there are several to choose
   * from. Each tunnel is stopped as soon as it has been measured.
   */
  async findWarpConfigs() {
    if (this.status.state !== "stopped") throw new Error("Disconnect first: configs are tested on your own network, not through the VPN");
    if (this.scanningWarp) throw new Error("Already finding WARP configs");
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    this.scanningWarp = true;
    this.ownSearch = false;
    this.diagnosisState = "stopped";
    try {
      (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
      const stopped = () => {
        if (this.status.state !== "stopped") throw new Cancelled();
      };
      if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) await this.registerWarp(stopped);
      const methods = this.readyMethods(WARP_FIND_METHODS);
      const found = /* @__PURE__ */ new Map();
      let speedTurn = Promise.resolve();
      const tryMethod = async (method, timeoutMs) => {
        const w = await this.launchWarpApart(method, await freePort(), { fresh: true, timeoutMs, halt: () => this.status.state !== "stopped" });
        try {
          for (let i = 0; i < 25 && !w.exit; i++) await new Promise((r) => setTimeout(r, 200));
          if (!w.peer) throw new Error(`${warpLabel(method)}: no gateway in the log`);
          const key = `${method}@${w.peer}`;
          if (found.has(key) || found.size >= WARP_FIND_MAX) return;
          const entry = { method, peer: w.peer, exit: w.exit, readyMs: w.readyMs };
          found.set(key, entry);
          const speed = speedTurn.then(() => quickSpeed(w.port));
          speedTurn = speed.catch(() => void 0);
          Object.assign(entry, await speed);
          entry.exit ??= w.exit;
          this.log(`Free WARP: ${warpLabel(method)} works on ${w.peer}${w.exit ? `, exit ${w.exit}` : ""} (${(w.readyMs / 1e3).toFixed(1)} s, down ${entry.downMbps ?? "?"} / up ${entry.upMbps ?? "?"} Mbps)`);
        } finally {
          this.warpChildren.delete(w.child);
          await killProcess(w.child);
        }
      };
      this.log(`Free WARP: finding configs (${methods.map(warpLabel).join(", ")})`);
      const first = await Promise.allSettled(methods.map((m) => tryMethod(m)));
      for (const r of first) if (r.status === "rejected") this.log(`Free WARP: ${r.reason instanceof Error ? r.reason.message : r.reason}`);
      stopped();
      const working = methods.filter((_, i) => first[i].status === "fulfilled");
      if (working.includes("gool") && working.includes("h3")) working.push("gool-h3");
      if (working.includes("mim-h2") && working.includes("h3")) working.push("mim");
      const deadline = Date.now() + WARP_FIND_MORE_MS;
      for (let round = 0; round < WARP_FIND_ROUNDS && working.length && found.size < WARP_FIND_MAX && Date.now() < deadline; round++) {
        await Promise.allSettled(working.map((m) => tryMethod(m, WARP_FIND_ATTEMPT_MS)));
        stopped();
      }
      this.log(`Free WARP: ${found.size} config${found.size === 1 ? "" : "s"} found`);
      return [...found.values()];
    } finally {
      this.scanningWarp = false;
    }
  }
  /** A local SOCKS port whose traffic always goes through the VPN, while connected. */
  get vpnPort() {
    return this.status.state === "running" ? this.probePort || void 0 : void 0;
  }
  /** Calls Cloudflare's account API: through the VPN if connected, otherwise directly, then through a temporary WARP tunnel. */
  async overWarpApi(use) {
    if (this.status.state === "running" && this.probePort) return use(this.probePort);
    try {
      return await use();
    } catch (e) {
      if (e instanceof WarpApiError || this.status.state !== "stopped") throw e;
      this.log(`Free WARP: Cloudflare's account service can't be reached directly (${e instanceof Error ? e.message : e}), trying through WARP`);
      return this.withWarpProxy((port) => use(port));
    }
  }
  /**
   * Binds the user's own WARP+ key to the account Free WARP uses. Cloudflare has a known bug where
   * an account that has already connected doesn't become WARP+, so if that happens the key goes on
   * a new account, which then replaces the old one. Throws if the account doesn't end up WARP+.
   */
  async setWarpKey(key) {
    if (!isWarpKey(key)) throw new Error("That doesn't look like a WARP+ key. It has three groups of eight letters and digits, like AAAAAAAA-BBBBBBBB-CCCCCCCC");
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
    const identity = (0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE);
    if (!(0, import_node_fs8.existsSync)(identity)) await this.registerWarp(() => void 0);
    const cred = warpCredentials((0, import_node_fs8.readFileSync)(identity, "utf8"));
    const refused = (e) => e instanceof WarpApiError ? new Error(`Cloudflare refused this key: ${e.message.split(key).join("(key)")}`) : e;
    return this.overWarpApi(async (port) => {
      const before = await getWarpAccount(cred, port);
      await putWarpLicense(cred, key, port).catch((e) => {
        throw refused(e);
      });
      const after = await getWarpAccount(cred, port);
      if (after.plus) {
        const state = this.readWarpState();
        this.writeWarpState({ ...state, plusOriginalLicense: state.plusOriginalLicense ?? before.license });
        this.log("Free WARP: WARP+ key added to the account");
        return after;
      }
      this.log(`Free WARP: after adding the key, Cloudflare reports account type "${after.accountType}" with ${Math.round(after.premiumData / 1e9)} GB of WARP+ data`);
      const putBack = async (c, license) => {
        if (license) await putWarpLicense(c, license, port).catch((e) => this.log(`Free WARP: could not take the key off the account again (${e instanceof Error ? e.message : e})`, "warn"));
      };
      await putBack(cred, before.license);
      this.log("Free WARP: the account did not become WARP+, trying the key on a new account");
      const dir = (0, import_node_path5.join)(this.warpDir, `plus-${(0, import_node_crypto6.randomUUID)()}`);
      (0, import_node_fs8.mkdirSync)(dir, { recursive: true });
      try {
        await this.registerWarp(() => void 0, dir);
        const fresh = (0, import_node_fs8.readFileSync)((0, import_node_path5.join)(dir, WARP_IDENTITY_FILE), "utf8");
        const freshCred = warpCredentials(fresh);
        const freshBefore = await getWarpAccount(freshCred, port);
        await putWarpLicense(freshCred, key, port).catch((e) => {
          throw refused(e);
        });
        const freshAfter = await getWarpAccount(freshCred, port);
        if (!freshAfter.plus) {
          await putBack(freshCred, freshBefore.license);
          throw new Error("This key has no WARP+ on it: Cloudflare accepted it, but its account has no WARP+ data. Every 1.1.1.1 account has a key, even a free one. Your Free WARP account hasn't changed");
        }
        (0, import_node_fs8.writeFileSync)(identity, fresh);
        this.writeWarpState({ ...this.readWarpState(), plusOriginalLicense: freshBefore.license });
        this.log("Free WARP: WARP+ key added on a new account");
        return freshAfter;
      } finally {
        (0, import_node_fs8.rmSync)(dir, { recursive: true, force: true });
      }
    });
  }
  /** Takes the WARP+ key off the account, which frees its place among the key's five devices. */
  async clearWarpKey() {
    const identity = (0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE);
    const state = this.readWarpState();
    if (!(0, import_node_fs8.existsSync)(identity) || !state.plusOriginalLicense) return;
    const cred = warpCredentials((0, import_node_fs8.readFileSync)(identity, "utf8"));
    await this.overWarpApi((port) => putWarpLicense(cred, state.plusOriginalLicense, port));
    this.writeWarpState({ ...state, plusOriginalLicense: void 0 });
    this.log("Free WARP: WARP+ key removed from the account");
  }
  /** Runs `use` with the local port of a temporary WARP tunnel, to reach what the network blocks. Only while disconnected. */
  async withWarpProxy(use) {
    if (this.status.state !== "stopped") throw new Error("Bridge is connected");
    if (this.scanningWarp) throw new Error("Already finding WARP configs");
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
    const gen = this.startGen;
    if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) await this.registerWarp(() => this.checkCancelled(gen));
    const won = await this.raceWarpMethods(this.readyMethods(warpMethods({ method: "auto" })), gen);
    const losers = [...this.warpChildren].filter((c) => c !== won.child);
    for (const c of losers) this.warpChildren.delete(c);
    await Promise.all(losers.map((c) => killProcess(c)));
    try {
      return await use(won.port);
    } finally {
      this.warpChildren.delete(won.child);
      await killProcess(won.child);
    }
  }
  /** Drops configs whose name doesn't resolve, or leads to the user's own network as an address could. */
  async publicOutsideOwnNetwork(candidates) {
    const queue = [...candidates];
    const usable = [];
    const check = async () => {
      for (let s = queue.shift(); s; s = queue.shift()) {
        const host = s.engine === "xray" && s.xray ? xrayServer(s.xray).host : String(s.outbound.server);
        const r = host ? await this.resolver.resolve(host).catch(() => void 0) : void 0;
        if (r && !isPrivateAddress(r.ip)) usable.push(s);
      }
    };
    await Promise.all(Array.from({ length: 16 }, check));
    return usable;
  }
  /** A quick try of real traffic through each, a few at a time. The speeds are only rough, because they share the line. */
  async samplePublic(servers, workers) {
    const sampled = [];
    const queue = [...servers];
    const sample = async (slot) => {
      for (let server = queue.shift(); server; server = queue.shift()) {
        const current = server;
        await this.withLocalProxy(current, `public-test-proxy-${slot}`, async (port) => {
          const exit = await quickExit(port);
          if (exit && exit !== "IR") sampled.push({ server: current, exit, rough: await quickDown(port, PUBLIC_SAMPLE_BYTES, PUBLIC_SAMPLE_MS) });
        }).catch((e) => this.log(`Public configs: one couldn't be started (${e instanceof Error ? e.message : e})`));
      }
    };
    await Promise.all(Array.from({ length: workers }, (_, slot) => sample(slot)));
    return sampled;
  }
  /** The daily list: every config that answers and carries real HTTPS, up to `max`, fastest first. */
  async checkPublicConfigs(candidates, testUrl, max) {
    const usable = await this.publicOutsideOwnNetwork(candidates);
    const latency = await this.testLatency(usable, testUrl, { workers: 64, timeoutMs: 5e3, name: "public-test", quiet: true, tries: 1 });
    const answering2 = usable.filter((s) => (latency.get(s.id) ?? -1) >= 0).sort((a, b) => latency.get(a.id) - latency.get(b.id));
    this.log(`Public configs: ${answering2.length} of ${usable.length} answer`);
    const sampled = await this.samplePublic(spreadOut(answering2, max), 8);
    this.log(`Public configs: ${sampled.length} carry real HTTPS outside Iran`);
    return sampled.sort((a, b) => (b.rough ?? 0) - (a.rough ?? 0));
  }
  /**
   * Tests configs from public lists on the real network: which answer at all, then which of those
   * really carry HTTPS with valid certificates, leave outside Iran and move data quickly, and
   * finally, for the best, whether they stay steady, which blocked sites open and how fast they
   * are. Returns those it would keep, best first.
   */
  async findPublicConfigs(candidates, testUrl, progress) {
    const usable = await this.publicOutsideOwnNetwork(candidates);
    progress("test", usable.length);
    const latency = await this.testLatency(usable, testUrl, { workers: 40, timeoutMs: 5e3, name: "public-test", quiet: true, tries: 1 });
    const answering2 = usable.filter((s) => (latency.get(s.id) ?? -1) >= 0).sort((a, b) => latency.get(a.id) - latency.get(b.id));
    this.log(`Public configs: ${answering2.length} of ${usable.length} answer on this network`);
    const shortlist = pickSample(answering2, latency, PUBLIC_SAMPLE_MAX);
    progress("measure", shortlist.length);
    const sampled = await this.samplePublic(shortlist, PUBLIC_SAMPLE_WORKERS);
    sampled.sort((a, b) => (b.rough ?? 0) - (a.rough ?? 0) || latency.get(a.server.id) - latency.get(b.server.id));
    const finalists = sampled.slice(0, PUBLIC_MEASURE_MAX);
    progress("speed", finalists.length);
    const servers = finalists.map((f) => f.server);
    const rounds = [latency];
    for (let round = 0; round < 2 && servers.length; round++) rounds.push(await this.testLatency(servers, testUrl, { workers: 12, timeoutMs: 5e3, name: "public-test", quiet: true, tries: 1 }));
    const steady = [];
    const queue = [...finalists];
    const watch = async (slot) => {
      for (let next = queue.shift(); next; next = queue.shift()) {
        const { server, exit, rough } = next;
        const pings = rounds.map((r) => r.get(server.id) ?? -1).filter((ms) => ms >= 0);
        if (pings.length < 2) continue;
        await this.withLocalProxy(server, `public-test-proxy-${slot}`, async (port) => {
          const [held, sites] = await Promise.all([watchTunnel(port, Date.now() + PUBLIC_WATCH_MS, 800, () => false), checkSites(port)]);
          const probes = held.times.length + held.lost;
          const ok = sites.filter((s) => s.state === "ok").length;
          if (held.cut || held.lost / probes > PUBLIC_LOST_MAX || !sites.some((s) => s.state !== "dead")) return;
          steady.push({ server, exit, latency: middleOf(pings), downMbps: rough, jitterMs: jitterOf(held.times), probes, lost: held.lost, sites: { ok, of: sites.length } });
        }).catch(() => void 0);
      }
    };
    await Promise.all(Array.from({ length: PUBLIC_WATCH_WORKERS }, (_, slot) => watch(slot)));
    this.log(`Public configs: ${steady.length} of ${finalists.length} stay steady and open blocked sites`);
    const found = [];
    for (const f of steady) {
      const measured = await this.withLocalProxy(f.server, "public-test-proxy-0", async (port) => ({
        down: await quickDown(port, PUBLIC_MEASURE_BYTES, PUBLIC_MEASURE_MS),
        // Iran's firewall lets many connections download while it holds their upload back, and no ping shows that.
        up: await quickUp(port, PUBLIC_UP_BYTES, PUBLIC_UP_MS)
      })).catch(() => void 0);
      found.push({ ...f, downMbps: measured?.down ?? f.downMbps, upMbps: measured?.up });
    }
    const kept = rankPublic(found).slice(0, PUBLIC_KEEP);
    this.log(`Public configs: ${kept.length} kept, ${kept.map((f) => `${f.downMbps ?? "?"} Mbps down / ${f.upMbps ?? "?"} up / ${f.latency} ms / ${f.sites?.ok} sites${f.lost ? ` / ${f.lost} lost` : ""}`).join(", ")}`);
    return kept;
  }
  readWarpState() {
    try {
      return JSON.parse((0, import_node_fs8.readFileSync)((0, import_node_path5.join)(this.warpDir, WARP_STATE_FILE), "utf8"));
    } catch {
      return {};
    }
  }
  writeWarpState(state) {
    try {
      (0, import_node_fs8.writeFileSync)((0, import_node_path5.join)(this.warpDir, WARP_STATE_FILE), JSON.stringify(state));
    } catch {
    }
  }
  /**
   * The tunnel in use stopped carrying traffic, and Bridge is about to connect again. When it died
   * soon after connecting, its server name is to blame, so the new connection uses the next one
   * (if Bridge has already moved on, that one stays).
   */
  markDeadWarpName() {
    const won = this.wonWarp;
    if (won) this.blameWarpWay(won);
  }
  /**
   * The tunnel keeps losing its traffic right after connecting, which is how Iran's firewall
   * treats a MASQUE server name it has learned: the next connect uses the next name. Bridge's
   * health check connects again by itself (see recoverWarp in index.ts).
   */
  switchMasqueSni(sni) {
    const state = this.readWarpState();
    const marked = { ...state, sniCut: markSnis(state, [sni]) };
    if (masqueSni(state) !== sni) {
      this.writeWarpState(marked);
      return masqueSni(state);
    }
    const next = nextMasqueSni(sni, marked);
    if (next === sni) {
      this.writeWarpState(marked);
      return;
    }
    this.writeWarpState({ ...marked, sni: next, sniChosen: void 0 });
    this.log(`Free WARP: the network keeps dropping the tunnel's traffic, as Iran's firewall does with a server name it has learned; moving to ${next} instead of ${sni}`, "warn");
    return next;
  }
  /** The server name Free WARP uses now, and the last network test. */
  warpNames() {
    const state = this.readWarpState();
    return { current: masqueSni(state), chosen: !!state.sniChosen, last: this.lastDiagnosis, working: state.sniWorking ?? [], fast: fastWay(state) };
  }
  /** Free WARP races every way again instead of starting with the speed finder's. */
  forgetWarpSpeed() {
    const state = this.readWarpState();
    if (state.fast) {
      this.writeWarpState({ ...state, fast: void 0 });
      this.log("Free WARP: forgot the speed finder's fastest way; Fastest races every way again");
    }
    return this.warpNames();
  }
  lastSpeedFind;
  speedAbort;
  /**
   * The WARP speed finder, on the real network (Bridge must be disconnected): for each of the best
   * clean names, a WARP tunnel over HTTP/2, over HTTP/2 with a split ClientHello and (once) over
   * HTTP/3, each on the gateway a fresh scan finds; then a download through it, and pings until it
   * has held for half a minute. The best way of that round is tried on two more gateways. The
   * fastest that held is saved, and Fastest connects with it, on that gateway, before racing.
   */
  async findWarpSpeed(onUpdate) {
    if (this.status.state !== "stopped") throw new Error("Disconnect first: the test runs on your own network, not through the VPN");
    if (this.scanningWarp) throw new Error("Already testing or finding WARP configs");
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    this.scanningWarp = true;
    this.ownSearch = false;
    this.diagnosisStopped = false;
    this.diagnosisState = "stopped";
    this.speedAbort = new AbortController();
    const f = { running: true, startedAt: Date.now(), tries: speedFindTries(masqueSniOrder(this.readWarpState()), this.readyMethods(["h3", "wireguard"]).includes("wireguard")) };
    const emit = () => {
      this.lastSpeedFind = structuredClone(f);
      onUpdate(this.lastSpeedFind);
    };
    const show = (x) => `${warpLabel(x.method)} + ${x.name}${x.again ? " (another gateway)" : ""}: ${x.state === "ok" || x.state === "cut" ? `${x.mbps ?? 0} Mbps${x.pingMs ? `, ${x.pingMs} ms` : ""}${x.state === "cut" ? ", then cut" : ""}` : x.state}${x.peer ? ` via ${x.peer}` : ""}`;
    try {
      emit();
      this.log(`WARP speed finder: ${f.tries.length} ways`);
      (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
      if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) await this.registerWarp(() => {
        if (this.diagnosisHalted) throw new Cancelled();
      });
      if (await directPing(8e3).catch(() => void 0) === void 0) throw new Error("Your own internet doesn't work right now, so WARP can't be tested");
      const runAll = async () => {
        for (const x of f.tries) {
          if (this.diagnosisHalted) throw new Cancelled();
          if (x.state !== "waiting") continue;
          x.state = "running";
          emit();
          await this.measureWarpWay(x, emit);
          if (this.diagnosisHalted) throw new Cancelled();
          this.log(`WARP speed finder: ${show(x)}`);
          emit();
        }
      };
      await runAll();
      const first = fastestTry(f.tries);
      if (first) {
        f.tries.push(...Array.from({ length: SPEED_FIND_AGAIN }, () => ({ method: first.method, name: first.name, state: "waiting", again: true })));
        emit();
        await runAll();
      }
      const best = fastestTry(f.tries);
      if (!best) throw new Error("No way into WARP carried traffic for half a minute on this network. Run the SNI finder for other clean names, or try Firefox VPN.");
      f.best = { method: best.method, name: best.name, peer: best.peer, mbps: best.mbps, at: Date.now(), net: await currentNetwork(this.paths.hello) };
      const state = this.readWarpState();
      this.writeWarpState({ ...state, fast: f.best, sni: best.name, sniChosen: void 0 });
      this.log(`WARP speed finder: fastest is ${warpLabel(best.method)} with ${best.name} via ${best.peer} (${best.mbps} Mbps); Fastest connects with it from now on`);
    } catch (e) {
      f.error = e instanceof Cancelled || this.speedAbort.signal.aborted ? "Stopped" : e instanceof Error ? e.message : String(e);
      for (const x of f.tries) if (x.state === "running") x.state = "waiting";
    } finally {
      this.scanningWarp = false;
      this.speedAbort = void 0;
      f.running = false;
      f.finishedAt = Date.now();
      emit();
    }
    return this.lastSpeedFind;
  }
  /** One way: a fresh tunnel, a download through it, then pings until it has held SPEED_FIND_HOLD_MS. */
  async measureWarpWay(x, emit) {
    let w;
    try {
      w = await this.launchWarpApart(x.method, await freePort(), { fresh: true, timeoutMs: FAST_WARP_METHODS.includes(x.method) ? WARP_TEST_UDP_MS : WARP_TEST_NAME_MS, sni: x.name, halt: () => this.diagnosisHalted });
    } catch {
      x.state = this.diagnosisHalted ? "waiting" : "no-tunnel";
      return;
    }
    try {
      x.peer = w.peer;
      x.readyMs = w.readyMs;
      const t0 = Date.now();
      x.pingMs = await quickPing(w.port, 5e3);
      emit();
      const got = await measure(socksDialer(w.port), false, SPEED_FIND_MEASURE, {
        signal: this.speedAbort?.signal,
        onMbps: (m) => {
          x.mbps = Math.round(m * 10) / 10;
          emit();
        }
      }).catch(() => void 0);
      x.mbps = got ? Math.round(got.mbps * 10) / 10 : 0;
      emit();
      let held = !!got && got.mbps > 0 && !w.stalled;
      while (held && Date.now() - t0 < SPEED_FIND_HOLD_MS && !this.diagnosisHalted) {
        await this.testPause(5e3);
        const ms = await quickPing(w.port, 5e3);
        if (ms === void 0 || w.stalled) held = false;
        else x.pingMs = Math.min(x.pingMs ?? ms, ms);
      }
      if (this.diagnosisHalted) return void (x.state = "waiting");
      x.state = held ? "ok" : "cut";
    } finally {
      this.warpChildren.delete(w.child);
      await killProcess(w.child);
    }
  }
  /** Drops a name from the clean ones; if Free WARP was using it, Bridge picks the next. */
  forgetWarpName(name) {
    const n = name.trim().toLowerCase();
    const state = this.readWarpState();
    const using = masqueSni(state) === n;
    this.writeWarpState({ ...state, sniWorking: (state.sniWorking ?? []).filter((x) => x !== n), ...using ? { sni: void 0, sniChosen: void 0 } : {} });
    this.log(`Free WARP: ${n} removed from the clean server names${using ? `; now using ${masqueSni(this.readWarpState())}` : ""}`);
    return this.warpNames();
  }
  /** Makes Free WARP use `name`; empty goes back to Bridge choosing. Takes effect on the next connect. */
  setWarpName(name) {
    const n = name.trim().toLowerCase();
    if (n && !isHostName(n)) throw new Error(`"${name}" is not a server name. It looks like chatgpt.com`);
    const state = this.readWarpState();
    (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
    this.writeWarpState({ ...state, sni: n || void 0, sniChosen: n ? true : void 0 });
    this.log(n ? `Free WARP: server name set to ${n}` : `Free WARP: Bridge chooses the server name again (${masqueSni({ ...state, sni: void 0 })})`);
    return this.warpNames();
  }
  lastDiagnosis;
  /** The name test that runs now was started by Bridge itself, not by the user. */
  ownSearch = false;
  diagnosisStopped = false;
  stopWarpDiagnosis() {
    this.diagnosisStopped = true;
    this.speedAbort?.abort();
    if (this.scanningWarp) {
      const tests = this.status.state === "stopped" ? [...this.warpChildren] : [...this.testChildren];
      for (const c of tests) {
        this.warpChildren.delete(c);
        void killProcess(c);
      }
    }
  }
  /** Waits `ms`, or less once the test is stopped. */
  async testPause(ms) {
    const until = Date.now() + ms;
    while (Date.now() < until && !this.diagnosisHalted) await new Promise((r) => setTimeout(r, Math.min(250, until - Date.now())));
  }
  /**
   * Stopped by the user, or Bridge connected or disconnected since the test began: its tunnels and
   * checks were set up for the state it began in.
   */
  get diagnosisHalted() {
    return this.diagnosisStopped || this.status.state !== this.diagnosisState;
  }
  /** Whether the test began while disconnected or while connected. */
  diagnosisState = "stopped";
  /**
   * The network test, on the real network (Bridge must be disconnected): the internet itself, a
   * WARP address, UDP (HTTP/3), then a real WARP tunnel over HTTP/2 (over IPv4, and over IPv6 where
   * the network has it, since the firewall treats them apart) with each server name, kept
   * busy for half a minute, since the firewall lets a tunnel with a name it has learned connect and
   * cuts it seconds later. The best name that works becomes the one Free WARP uses, unless the user
   * picked one that still works. With `only`, tests just those names.
   *
   * With `find` it is the SNI finder: a quick TLS check of the online list plus `only` (the
   * user's own names), and a real tunnel for each name that passes, as soon as it passes (see
   * sniFinderNames). The user's names and Bridge's own get a tunnel whatever the TLS check says: it
   * asks a single WARP address, and Aether knows many more. The clean names are kept even when the
   * user stops it halfway.
   */
  async diagnoseWarp(only, onUpdate, find = false, background = false) {
    const connected = this.status.state === "running";
    if (!connected && this.status.state !== "stopped") throw new Error("Wait until Bridge has finished connecting or disconnecting, then test");
    if (this.scanningWarp) throw new Error("Already testing or finding WARP configs");
    const exe = this.paths.aether;
    if (!exe || !(0, import_node_fs8.existsSync)(exe)) throw new Error("WARP core (aether.exe) not found; reinstall Bridge");
    const own = [...new Set((only ?? []).map((n) => n.trim().toLowerCase()).filter(Boolean))];
    const bad = own.find((n) => !isHostName(n));
    const finderNames = () => sniFinderNames(this.readWarpState(), this.sniList?.names() ?? [], own);
    let names = find ? finderNames() : own.length ? own : WARP_SNI_CANDIDATES;
    if (bad) throw new Error(`"${bad}" is not a server name. It looks like chatgpt.com`);
    const partial = find || !!only?.length;
    this.scanningWarp = true;
    this.ownSearch = background;
    this.diagnosisStopped = false;
    this.diagnosisState = this.status.state;
    const local = connected ? this.directSource : void 0;
    const local6 = internetIpv6(connected ? this.realAdapter : void 0);
    const ways = local6 ? ["h2", "h2-ipv6"] : ["h2"];
    const tally = { h2: { ok: 0, bad: 0 }, "h2-ipv6": { ok: 0, bad: 0 } };
    const passedWays = /* @__PURE__ */ new Map();
    const d = {
      running: true,
      startedAt: Date.now(),
      checks: find ? ["internet", "udp", "hidden"].map((id) => ({ id, state: "waiting" })) : only?.length ? [] : ["internet", "address", "udp", "hidden"].map((id) => ({ id, state: "waiting" })),
      names: find ? [] : names.map((name) => ({ name, state: "waiting" })),
      current: masqueSni(this.readWarpState()),
      ...find ? { finder: { total: names.length, checked: 0, passed: 0 } } : {},
      ...background ? { background } : {}
    };
    const gentle = background && connected;
    let screening = find;
    const unanswered = [];
    const emit = () => {
      this.lastDiagnosis = structuredClone(d);
      onUpdate(this.lastDiagnosis);
    };
    const check = async (id, test) => {
      const c = d.checks.find((x) => x.id === id);
      if (!c) return;
      c.state = "running";
      emit();
      const ms = await test().catch(() => void 0);
      Object.assign(c, ms === void 0 ? { state: this.diagnosisHalted ? "skipped" : "fail" } : { state: "ok", ms });
      emit();
    };
    const save = () => {
      const tested = d.names.filter((n) => n.state !== "waiting" && n.state !== "running").map((n) => n.name);
      const working = d.names.filter((n) => n.state === "works").sort((a, b) => (b.okProbes ?? 0) - (a.okProbes ?? 0) || (a.readyMs ?? 0) - (b.readyMs ?? 0)).map((n) => n.name);
      const cutNow = d.names.filter((n) => n.state === "cut").map((n) => n.name);
      const read = this.readWarpState();
      const failed = find && d.finder.passed ? [...unanswered, ...d.names.filter((n) => n.state === "no-tunnel").map((n) => n.name)] : [];
      const state = { ...read, sniCut: markSnis(read, cutNow, working), sniFailed: markFailedSnis(read, failed, working) };
      this.writeWarpState(state);
      if (working.length) {
        const known = partial ? (state.sniWorking ?? []).filter((n) => !tested.includes(n)) : [];
        const cur = masqueSni(state);
        const keep = (!tested.includes(cur) || working.includes(cur)) && (!!state.sniChosen || partial);
        const sni = keep ? cur : working[0];
        this.writeWarpState({ ...state, sniWorking: [...working, ...known], sni, sniChosen: keep && state.sniChosen || void 0 });
      } else if (partial && state.sniWorking?.some((n) => tested.includes(n))) {
        this.writeWarpState({ ...state, sniWorking: state.sniWorking.filter((n) => !tested.includes(n)) });
      }
      d.current = masqueSni(this.readWarpState());
    };
    try {
      emit();
      if (find && this.sniList) {
        await Promise.race([this.sniList.refresh(), this.testPause(SNI_LIST_WAIT_MS)]);
        names = finderNames();
        d.finder.total = names.length;
        emit();
      }
      this.log(
        (find ? `SNI finder${background ? " (in the background)" : ""}: ${names.length} server names` : `Free WARP network test: ${only?.length ? names.join(", ") : `internet, WARP address, UDP and ${names.length} server names`}`) + (local6 ? ", over IPv4 and IPv6" : ", over IPv4 (this network has no IPv6)") + (connected ? " (while connected; the tests go past the VPN, on your own network)" : "")
      );
      (0, import_node_fs8.mkdirSync)(this.warpDir, { recursive: true });
      if (!(0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.warpDir, WARP_IDENTITY_FILE))) await this.registerWarp(() => {
        if (this.diagnosisHalted) throw new Cancelled();
      });
      const api = this.api;
      await check("internet", async () => connected && api ? ((h) => h.ok ? h.latency : void 0)(await this.probeDirect(api)) : directPing(8e3));
      await check("address", async () => {
        const v4 = await tcpPing(WARP_TEST_ADDRESS, 443, 5e3, local).catch(() => void 0);
        if (v4 !== void 0 || !local6) return v4;
        const v6 = await tcpPing(WARP_TEST_ADDRESS6, 443, 5e3, connected ? local6 : void 0);
        d.checks.find((c) => c.id === "address").ipv6 = true;
        return v6;
      });
      if (d.checks.find((c) => c.id === "internet")?.state === "fail") throw new Error("Your own internet doesn't work right now, so WARP can't be tested");
      const udp = check("udp", async () => {
        const w = await this.launchWarp("h3", await freePort(), { fresh: true, timeoutMs: WARP_TEST_UDP_MS });
        try {
          return await quickPing(w.port) !== void 0 ? w.readyMs : void 0;
        } finally {
          this.warpChildren.delete(w.child);
          await killProcess(w.child);
        }
      });
      const hidden = check("hidden", async () => {
        const first = this.helloStyle;
        for (const style of [first, first === 0 ? 1 : 0]) {
          if (this.diagnosisHalted) return void 0;
          const w = await this.launchWarp("h2-hidden", await freePort(), { fresh: true, style, peer: takeGateway(this.gatewaysUsed), timeoutMs: WARP_TEST_HIDDEN_MS, halt: () => this.diagnosisHalted }).catch(() => void 0);
          if (!w) continue;
          try {
            if (sniVerdict((await this.holdTunnel(w)).map((x) => x.ok)) !== "works" || w.stalled || this.diagnosisHalted) continue;
            this.writeWarpState({ ...this.readWarpState(), helloStyle: style });
            return w.readyMs;
          } finally {
            this.warpChildren.delete(w.child);
            await killProcess(w.child);
          }
        }
        return void 0;
      });
      const screen = async () => {
        let i = 0;
        const one = async () => {
          while (i < names.length && !this.diagnosisHalted && !enough() && !timeUp() && !hopeless()) {
            const name = names[i++];
            const always = own.includes(name) || MASQUE_SNIS.includes(name);
            if (always) d.names.push({ name, state: "waiting" });
            const [v4, v6] = await Promise.all([
              tlsScreen(WARP_TEST_ADDRESS, 443, name, SNI_SCREEN_MS, local),
              local6 ? tlsScreen(WARP_TEST_ADDRESS6, 443, name, SNI_SCREEN_MS, connected ? local6 : void 0, true) : void 0
            ]);
            d.finder.checked++;
            if (v4 !== void 0 || v6 !== void 0) {
              d.finder.passed++;
              if (!always) {
                passedWays.set(name, [...v4 !== void 0 ? ["h2"] : [], ...v6 !== void 0 ? ["h2-ipv6"] : []]);
                d.names.push({ name, state: "waiting" });
              }
            } else if (!this.diagnosisHalted && !always) unanswered.push(name);
            emit();
          }
        };
        await Promise.all(Array.from({ length: gentle ? SNI_BACKGROUND_SCREEN : SNI_SCREEN_PARALLEL }, one));
        screening = false;
      };
      const enough = () => find && (d.names.filter((n) => n.state === "works").length >= SNI_FINDER_ENOUGH || background && d.checks.some((c) => c.id === "hidden" && c.state === "ok"));
      const timeUp = () => find && Date.now() - d.startedAt > SNI_FINDER_MS;
      const hopeless = () => gentle && !d.names.some((n) => n.state === "works") && d.names.filter((n) => n.state === "cut" || n.state === "no-tunnel").length >= SNI_HOPELESS_AFTER;
      let next = 0;
      const worker = async () => {
        while (!this.diagnosisHalted && !enough() && !timeUp() && !hopeless()) {
          if (next >= d.names.length) {
            if (!screening) return;
            await new Promise((r) => setTimeout(r, 300));
            continue;
          }
          const n = d.names[next++];
          n.state = "running";
          emit();
          await this.testWarpName(n, emit, find ? SNI_FINDER_NAME_MS : WARP_TEST_NAME_MS, passedWays.get(n.name) ?? ways, tally);
          emit();
        }
      };
      await Promise.all([udp, hidden, ...find ? [screen()] : [], ...Array.from({ length: gentle ? SNI_BACKGROUND_PARALLEL : find ? SNI_FINDER_PARALLEL : WARP_TEST_PARALLEL }, worker)]);
      if (hopeless()) {
        d.hopeless = true;
        this.log("SNI finder: every name tried here was cut or did not connect, so Bridge leaves it for now");
      }
      if (enough() || timeUp() || d.hopeless) d.names = d.names.filter((n) => n.state !== "waiting");
      if (this.diagnosisHalted) throw new Cancelled();
      save();
      const show = (n) => `${n.name} ${n.state}${n.ipv6 ? " over IPv6" : ""}${n.state === "cut" && n.cutAfterS !== void 0 ? ` after ${n.cutAfterS} s` : ""}`;
      this.log(
        `${find ? `SNI finder: ${d.finder.passed} of ${names.length} passed the TLS check` : `Free WARP network test: ${d.checks.map((c) => `${c.id} ${c.state}`).join(", ")}`}${d.checks.length || find ? "; " : ""}${d.names.map(show).join(", ")}${find ? `; HTTP/3 ${d.checks.find((c) => c.id === "udp")?.state}, hidden name ${d.checks.find((c) => c.id === "hidden")?.state}` : ""}. Server name now: ${d.current}`
      );
    } catch (e) {
      d.error = e instanceof Cancelled ? "Stopped" : e instanceof Error ? e.message : String(e);
      if (find) save();
      for (const n of d.names) if (n.state === "running") n.state = "waiting";
      for (const c of d.checks) if (c.state === "waiting" || c.state === "running") c.state = "skipped";
    } finally {
      this.scanningWarp = false;
      d.running = false;
      d.finishedAt = Date.now();
      emit();
    }
    return this.lastDiagnosis;
  }
  /** One name, each way in turn until one carries it; otherwise what the way that got furthest did. */
  async testWarpName(n, emit, connectMs, ways, tally) {
    const left = new Set(ways);
    let best;
    while (left.size && !this.diagnosisHalted) {
      const way = orderSniWays([...left], tally)[0];
      left.delete(way);
      const r = { name: n.name, state: "running", ipv6: way === "h2-ipv6" || void 0 };
      const show = () => {
        Object.assign(n, { readyMs: void 0, probes: void 0, okProbes: void 0, cutAfterS: void 0, ...r });
        emit();
      };
      show();
      await this.testWarpNameOver(way, r, show, connectMs);
      if (this.diagnosisHalted) break;
      tally[way][r.state === "works" ? "ok" : "bad"]++;
      if (!best || r.state === "works" || r.state === "cut" && best.state === "no-tunnel") best = r;
      if (r.state === "works") break;
      for (const w of left) if (!orderSniWays(ways, tally).includes(w)) left.delete(w);
    }
    Object.assign(n, { readyMs: void 0, probes: void 0, okProbes: void 0, cutAfterS: void 0, ipv6: void 0 }, this.diagnosisHalted && best?.state !== "works" ? { state: "waiting" } : best);
  }
  /** Keeps a test tunnel busy for half a minute with a small request every few seconds. */
  async holdTunnel(w, onAnswer) {
    const answers2 = [];
    const t0 = Date.now();
    while (Date.now() - t0 < WARP_TEST_PROBE_MS && !w.stalled && !this.diagnosisHalted) {
      const at = Date.now();
      const ok = await quickPing(w.port, 5e3) !== void 0;
      answers2.push({ ok, atMs: Date.now() - t0 });
      onAnswer?.(ok);
      await this.testPause(Math.max(0, WARP_TEST_PROBE_EVERY_MS - (Date.now() - at)));
    }
    return answers2;
  }
  /** One name in a real tunnel: connects, then sends a small request every few seconds for half a minute. */
  async testWarpNameOver(way, n, emit, connectMs) {
    let w;
    try {
      w = await this.launchWarpApart(way, await freePort(), { fresh: true, quiet: true, timeoutMs: connectMs, sni: n.name, halt: () => this.diagnosisHalted });
    } catch {
      n.state = this.diagnosisHalted ? "waiting" : "no-tunnel";
      return;
    }
    try {
      n.readyMs = w.readyMs;
      n.probes = 0;
      n.okProbes = 0;
      const answers2 = await this.holdTunnel(w, (ok) => {
        n.probes++;
        if (ok) n.okProbes++;
        emit();
      });
      if (this.diagnosisHalted) return void (n.state = "waiting");
      n.state = w.stalled ? "cut" : sniVerdict(answers2.map((x) => x.ok));
      if (n.state === "cut") n.cutAfterS = Math.round((answers2.filter((x) => x.ok).pop()?.atMs ?? 0) / 1e3);
    } finally {
      this.warpChildren.delete(w.child);
      await killProcess(w.child);
    }
  }
  /**
   * Runs the WARP attempts at the same time. The first that works wins, unless `prefer` is still
   * running: then it gets a little longer (Gool WARP_PREFER_WAIT_MS, HTTP/3 WARP_PREFER_H3_MS),
   * wins outright if it makes it, and the first one is used if it doesn't.
   */
  raceWarp(attempts, prefer, account, stopped) {
    return new Promise((resolve, reject) => {
      const foreign = !!prefer && prefersForeignExit(prefer);
      const wanted = new Set(attempts.map((a) => a.method).filter((m) => !!prefer && (foreign ? prefersForeignExit(m) : FAST_WARP_METHODS.includes(m))));
      const errors = [];
      let settled = 0;
      let fallback;
      let wait;
      let done = false;
      const finish = (w) => {
        if (done) return;
        done = true;
        clearTimeout(wait);
        resolve(w);
      };
      for (const a of attempts) {
        const opts = { account, halt: () => done || stopped() };
        const launch2 = a.method === "h2" ? this.launchWarp(a.method, a.port, opts) : this.launchWarpApart(a.method, a.port, opts);
        launch2.then((w) => this.proven(w, opts.halt)).then(
          (w) => {
            settled++;
            if (wanted.has(a.method)) return finish(w);
            if (fallback) return;
            fallback = w;
            if (!wanted.size) return finish(w);
            const gool = foreign;
            const ms = gool ? WARP_PREFER_WAIT_MS : WARP_PREFER_H3_MS;
            this.log(`Free WARP: ${warpLabel(a.method)} works; waiting up to ${ms / 1e3} s for ${gool ? "a way with two hops, which exits outside Iran" : "HTTP/3 or WireGuard, the fastest"}`);
            this.progress(gool ? "Found a way. Waiting a little longer for an exit outside Iran" : "Found a way. Giving HTTP/3 and WireGuard, the fastest, a few seconds");
            wait = setTimeout(() => finish(w), ms);
          },
          (e) => {
            settled++;
            wanted.delete(a.method);
            errors.push(e);
            if (fallback && !wanted.size) return finish(fallback);
            if (settled === attempts.length && !fallback && !done) {
              done = true;
              reject(new AggregateError(errors));
            }
          }
        );
      }
    });
  }
  log(text, level = "info") {
    const line = { time: Date.now(), level, text };
    this.logs.push(line);
    if (this.logs.length > MAX_LOGS) this.logs.splice(0, this.logs.length - MAX_LOGS);
    this.emit("log", line);
  }
  setStatus(s) {
    this.status = s;
    this.emit("status", s);
  }
  /** While connecting, tells the window what Bridge is doing now, so a long connect isn't a mystery. */
  /** `hops`: the tunnels being tried now, for the picture on the Dashboard. */
  progress(text, hops = this.status.hops) {
    if (this.status.state === "starting") this.setStatus({ ...this.status, progress: text, hops });
  }
  /** Warned this session that an app got a censored DNS answer (see coreLine). */
  censoredDnsWarned = false;
  censoredDnsFlushedAt = 0;
  /** For the Direct internet ping (see probeDirect): the real adapter's IP in TUN modes, and the test sites' IPs. */
  directSource;
  directIps = {};
  directTimeoutFlushedAt = 0;
  /**
   * An address timed out on the direct network: the DNS relay stops offering it, and the DNS caches
   * are cleared so apps ask again and get another one (at most every so often, because clearing
   * them makes the next lookups slower).
   */
  onDirectTimeout(ip) {
    if (!this.dnsRelay?.markUnreachable(ip)) return;
    if (Date.now() - this.directTimeoutFlushedAt < DIRECT_TIMEOUT_FLUSH_MS) return;
    this.directTimeoutFlushedAt = Date.now();
    if (this.api) void clashPost(this.api, "/cache/dns/flush").catch(() => void 0);
    void flushDns();
  }
  coreLine = (line, isErr) => {
    const level = /\b(ERROR|FATAL)\b/.test(line) ? "error" : /\bWARN\b/.test(line) ? "warn" : isErr ? "warn" : "info";
    const text = line.replace(/\x1b\[[0-9;]*m/g, "");
    this.log(text, level);
    const timedOut = text.match(DIRECT_TIMEOUT)?.[1];
    if (timedOut) this.onDirectTimeout(timedOut);
    if (/inbound connection (from \S+ )?to 10\.10\.34\.\d+:/.test(text)) {
      if (Date.now() - this.censoredDnsFlushedAt > 6e4) {
        this.censoredDnsFlushedAt = Date.now();
        void flushDns();
      }
      if (!this.censoredDnsWarned) {
        this.censoredDnsWarned = true;
        this.log("An app got a censored DNS answer from your ISP (10.10.34.x) instead of Bridge, so a blocked site may not open even on VPN. Bridge cleared Windows' DNS cache so it asks again; if it keeps happening, turn on Strict mode in Settings.", "warn");
      }
    }
  };
  /**
   * `alternates` are other servers to keep ready in the same config, so switching to one of them
   * later (switchServer) needs no restart: every server but WARP, with the tested ones first (Xray
   * ones through one shared xray.exe). If sing-box refuses one of them, it starts without them.
   */
  async start(server, settings, appRules, alternates = []) {
    let waited = false;
    if (this.scanningWarp && (this.ownSearch || this.testingWays || this.diagnosisState === "running")) {
      this.stopWayTest();
      this.stopWarpDiagnosis();
      const waiting = this.status.state === "stopped" ? ++this.startGen : void 0;
      if (waiting) this.setStatus({ state: "starting", mode: settings.mode, serverId: server.id, connectingAt: Date.now(), progress: "Stopping the test first" });
      const left = () => !!waiting && (this.status.state !== "starting" || waiting !== this.startGen);
      await pauseUntil(TEST_END_MS, () => !this.scanningWarp || left());
      if (left()) return;
      waited = !!waiting;
    }
    if (this.scanningWarp) {
      const error = "Bridge is still finding WARP configs; connect when it is done";
      if (waited) this.setStatus({ state: "stopped", error });
      throw new Error(error);
    }
    if (!waited && this.status.state !== "stopped") await this.stop();
    if (!(0, import_node_fs8.existsSync)(this.paths.singBox)) throw new Error(`sing-box not found at ${this.paths.singBox}`);
    this.setStatus({ state: "starting", mode: settings.mode, serverId: server.id, connectingAt: Date.now(), progress: "Checking your network" });
    this.settings = settings;
    this.censoredDnsWarned = false;
    this.openedWay = void 0;
    this.throughPort = void 0;
    this.warpRelayed = void 0;
    this.endEmergency();
    this.relayAuto = server.way?.hops.length === 1 && server.way.relay !== "none";
    const gen = ++this.startGen;
    if (this.sideWay) await Promise.race([this.sideWay, new Promise((r) => setTimeout(r, 8e3))]);
    const began = Date.now();
    const steps = [];
    const timed = async (name, p) => {
      const at = Date.now();
      try {
        return await p;
      } finally {
        steps.push(`${name} ${((Date.now() - at) / 1e3).toFixed(1)} s`);
      }
    };
    try {
      const api = { port: await freePort(), secret: (0, import_node_crypto6.randomUUID)() };
      const probePort = await freePort();
      const log = (text, level) => this.log(text, level);
      const usesWarp = isWarp(server);
      const usesFirefox = isFirefox(server);
      const usesWay = isWay(server);
      const pinning = Promise.all([usesWarp || usesFirefox || usesWay ? Promise.resolve(server) : this.pinServer(server), this.pinAlternates(alternates)]);
      pinning.catch(() => void 0);
      const driverInstalled = settings.mode === "per-app" && !!this.paths.perApp && await perAppDriverReady(this.paths.perApp);
      const routeProblem = driverInstalled ? await perAppRouteProblem(this.paths.perApp) : void 0;
      const redirect = driverInstalled && !routeProblem;
      if (settings.mode === "per-app" && !driverInstalled) {
        this.log("The Per-App driver is not installed, so Per-App uses the VPN adapter; connecting and disconnecting can interrupt apps that are not on the VPN, such as games. Install it from the Apps page.", "warn");
      }
      if (routeProblem) {
        this.log(`The Per-App driver can't work on this connection: ${routeProblem}. Per-App uses the VPN adapter this time, so connecting and disconnecting can interrupt apps that are not on the VPN. Turning off another VPN, or restarting Windows after installing the driver, may help.`, "warn");
      }
      const tun = usesTun(settings.mode) && !redirect;
      const ownDns = tun || redirect;
      const ways = usesWay ? timed("tunnels", isEmergency(server) ? this.viaEmergency(server, gen) : isAutoFree(server) ? this.viaAutoFree(server, gen) : this.viaWay(server, gen)) : void 0;
      ways?.catch(() => void 0);
      const throughKind = !usesWarp && !usesFirefox && !usesWay && settings.through && isThrough(settings.through) ? settings.through : void 0;
      const throughOpen = throughKind ? timed("free way first", this.openThrough(throughKind, gen)) : void 0;
      throughOpen?.catch(() => void 0);
      const ownServer = throughOpen ? Promise.all([throughOpen, pinning]).then(([w, [m]]) => {
        this.throughPort = w.port;
        this.openedWay = { hops: [...w.hops, { kind: "server", serverId: server.id }], failed: [] };
        this.log(`${server.name} connects through ${wayNames(w.hops)} (local SOCKS ${w.port})`);
        this.progress(`Connecting your config through ${wayNames(w.hops)}`, this.openedWay.hops);
        return m;
      }) : void 0;
      const net = ownDns ? await timed("network", networkInfo()) : { dnsServers: [], otherTunnels: [], defaultRoutes: [], bindPhysical: false };
      if (tun && net.defaultRoutes.length) this.log(`Default routes before connecting: ${net.defaultRoutes.join(", ")}`);
      const [localDns, main2, alternatesPinned] = await Promise.all([
        ownDns ? timed("DNS check", pickDirectDns(net.dnsServers, log)) : Promise.resolve(void 0),
        usesWarp ? timed("WARP", this.viaWarp(server, gen)) : usesFirefox ? timed("Firefox VPN", this.viaFirefox(server, gen)) : ways ?? ownServer ?? pinning.then(([m]) => m),
        timed("server addresses", pinning.then(([, a]) => a))
      ]);
      this.checkCancelled(gen);
      const { server: pinned, alternates: ready } = await timed("Xray", this.viaXray(main2, alternatesPinned, tun ? net.interfaceAlias : void 0));
      this.checkCancelled(gen);
      const wonWarp = usesWarp ? this.wonWarp : void 0;
      const sparePorts = wonWarp?.swappable ? await Promise.all(Array.from({ length: WARP_EXTRA_SLOTS }, freePort)) : [];
      const spares = sparePorts.map((port, i) => ({ ...pinned, id: `${pinned.id}${WARP_SPARE}${i + 1}`, name: `${pinned.name} (spare ${i + 1})`, outbound: socksOutbound(port) }));
      const dohDirect = localDns?.type === "https" ? localDns.working ?? [localDns.server] : [];
      if (dohDirect.length) this.log(`Direct apps resolve names with DNS-over-HTTPS ${dohDirect.join(", ")}`);
      else if (ownDns) {
        this.log(`DNS-over-HTTPS did not answer directly on this network, so Bridge's DNS asks it through the VPN${localDns ? ` (your network's DNS ${localDns.server} only as a last resort)` : ""}`, "warn");
      }
      if (ownDns) {
        this.dnsRelay = new DnsRelay({
          servers: (dohDirect.length ? dohDirect : DOH_SERVERS).map((host) => ({ host })),
          directDown: !dohDirect.length,
          plainDns: localDns?.type === "udp" ? localDns.server : void 0,
          localAddress: adapterIpv4(net.interfaceAlias),
          proxyPort: () => this.probePort,
          log
        });
      }
      const dnsRelayPort = await this.dnsRelay?.start();
      this.realAdapter = tun ? net.interfaceAlias : void 0;
      if (tun && settings.strictRoute && localDns?.type !== "https") this.log("DNS-over-HTTPS is not reachable on this network, so Strict mode stays off for this connection", "warn");
      const defaultInterface = net.bindPhysical ? net.interfaceAlias : void 0;
      if (net.otherTunnels.length) this.log(`Other tunnels are active: ${net.otherTunnels.join(", ")}. They may conflict with Bridge.`, "warn");
      if (defaultInterface) this.log(`Bridge traffic is bound to "${defaultInterface}" to stay out of other tunnels`);
      if (tun && net.otherInterface) this.log(`Apps set to "Other VPN" go through "${net.otherInterface}"`);
      else if (tun && appRules.some((r) => r.enabled && r.action === "other")) this.log('No other VPN adapter found; apps set to "Other VPN" go direct', "warn");
      const noIpv6 = tun && !hasInternetIpv6(net.interfaceAlias);
      if (noIpv6) this.log("This network has no IPv6, so the VPN adapter is IPv4 only");
      else if (tun) this.log(`"${net.interfaceAlias ?? "A network adapter"}" has IPv6, so the VPN adapter keeps IPv6 too`);
      const slots = redirect ? Math.max(APP_SLOTS_MIN, appSlots(appRules, Infinity).length + APP_SLOTS_SPARE) : 0;
      const redirectTo = redirect ? {
        ports: await Promise.all(Array.from({ length: slots }, () => freePort())),
        blockPort: await freePort(),
        sitesPort: await freePort(),
        user: (0, import_node_crypto6.randomUUID)().slice(0, 8),
        password: (0, import_node_crypto6.randomUUID)(),
        rules: appRules,
        exclude: this.ownPrograms()
      } : void 0;
      const cleanDns = !!dnsRelayPort;
      const dnsAddress = redirect && cleanDns ? await freeDnsAddress() : void 0;
      const dnsListen = dnsAddress ? { address: dnsAddress, port: 53 } : void 0;
      if (redirect && !cleanDns) this.log("Bridge's DNS did not start, so apps on the VPN keep your normal DNS; blocked sites (such as Discord) may not open in them", "warn");
      else if (redirect && !dnsListen) {
        const owners = await dnsPortOwners().catch(() => "");
        this.log(`Port 53 is in use by another program${owners ? ` (${owners})` : ""}, so apps on the VPN keep your normal DNS; blocked sites (such as Discord) may not open in them. Close that program or turn off its DNS, then reconnect.`, "warn");
      } else if (dnsAddress && dnsAddress !== "127.0.0.1") this.log(`127.0.0.1:53 is taken, so Bridge answers Windows' DNS on ${dnsAddress}`);
      const lanListen = settings.lanShare ? this.paths.lanListen ?? "0.0.0.0" : void 0;
      const lanFree = !!lanListen && await portIsFree(lanPort(settings), lanListen);
      if (lanListen && !lanFree) this.log(`Sharing with other devices is off for now: port ${lanPort(settings)} is in use by another program. Choose another port under Settings, Local proxy.`, "warn");
      const configWith = (others) => buildConfig({
        lanListen: lanFree ? lanListen : void 0,
        noIpv6,
        server: pinned,
        settings,
        appRules,
        clashApi: api,
        rulesDir: (0, import_node_fs8.existsSync)((0, import_node_path5.join)(this.paths.rulesDir, "geosite-ir.srs")) ? this.paths.rulesDir : void 0,
        cacheFile: (0, import_node_path5.join)(this.paths.dataDir, "cache.db"),
        appRulesDir: this.appRulesDir,
        localDns,
        dnsRelayPort,
        // xray.exe's traffic (a safety net; it is bound to the real adapter) and aether.exe's
        // (which can't be bound on Windows, so it does reach TUN) must not loop back into the VPN.
        // bridge-hello.exe finds its own way past TUN (see dial in native/hello). aether.exe always: the network test and SNI finder run it while connected to any server.
        bypassProcesses: [...this.xrayChild && this.paths.xray ? [this.paths.xray] : [], ...[this.paths.aether, this.paths.hello, ...usesWarp || usesWay || throughKind ? [this.paths.fox] : [], ...usesWay || this.warpRelayed || throughKind ? [this.paths.psiphon, this.paths.free, this.own.googleExe, this.paths.tor, this.paths.lantern, ...this.paths.tor ? [(0, import_node_path5.join)((0, import_node_path5.dirname)(this.paths.tor), "lyrebird.exe")] : []] : []].flatMap((p) => p ?? [])],
        dnsProcess: usesWay ? this.own.dnsExe : void 0,
        defaultInterface,
        otherInterface: tun ? net.otherInterface : void 0,
        probePort,
        alternates: [...others, ...spares],
        throughPort: this.throughPort,
        redirect: redirectTo,
        dnsListen,
        sites: siteDomains(this.sites)
      });
      const configFile = (0, import_node_path5.join)(this.paths.dataDir, "config.json");
      (0, import_node_fs8.writeFileSync)(configFile, JSON.stringify(configWith(ready), null, 2));
      const noQuic = await carriesTcpOnly(pinned);
      if (redirectTo) redirectTo.noQuic = noQuic;
      if (noQuic) this.log(`${server.name} carries TCP only, so apps are told at once that QUIC does not pass; calls and games over UDP don't work through it`);
      this.log(`Starting sing-box: ${server.name} (${settings.mode})`);
      this.progress(tun ? "Starting the VPN adapter" : "Starting the VPN");
      let kept = ready;
      let child;
      try {
        child = await timed("sing-box", launch(this.paths.singBox, configFile, this.paths.dataDir, api, this.coreLine));
      } catch (e) {
        this.checkCancelled(gen);
        if (!ready.length || e instanceof Cancelled) throw e;
        this.log(`sing-box did not start with the other servers ready (${e instanceof Error ? e.message : e}); starting with this one only, so switching servers will reconnect`, "warn");
        kept = [];
        (0, import_node_fs8.writeFileSync)(configFile, JSON.stringify(configWith([]), null, 2));
        child = await timed("sing-box again", launch(this.paths.singBox, configFile, this.paths.dataDir, api, this.coreLine));
      }
      if (this.status.state !== "starting" || gen !== this.startGen) {
        await killProcess(child);
        if (tun) await flushDns();
        throw new Cancelled();
      }
      this.child = child;
      this.api = api;
      this.probePort = probePort;
      this.tunUp = tun;
      this.selectable = new Set(kept.length ? [server.id, ...kept.map((s) => s.id)] : []);
      if (kept.length || spares.length) {
        await clashPut(api, "/proxies/proxy", { name: serverTag(server.id) });
        if (kept.length) this.log(`${kept.length} more server(s) ready; switching to them needs no reconnect`);
      }
      await this.setQuic(api, !noQuic);
      this.warpSlots = spares.length && wonWarp ? { tags: [serverTag(server.id), ...spares.map((s) => serverTag(s.id))], ports: [wonWarp.port, ...sparePorts], active: 0 } : void 0;
      this.warpOptions = usesWarp ? server.warp : void 0;
      this.child.once("exit", (code) => this.onUnexpectedExit(code));
      if (tun) await flushDns();
      if (redirectTo) {
        this.watchdog = startWatchdog(process.pid);
        if (dnsListen) this.dnsPointed = true;
        const pointing = dnsListen ? timed("Windows DNS", pointDnsHere(dnsListen.address, net.dnsServers)).catch((e) => this.log(`Could not point Windows DNS at Bridge: ${e instanceof Error ? e.message : e}`, "warn")) : Promise.resolve();
        this.progress("Starting the Per-App driver");
        this.redirect = redirectTo;
        this.slotPaths = appSlots(appRules, redirectTo.ports.length).map((a) => a.path);
        const [, run] = await Promise.all([pointing, timed("Per-App driver", startPerApp(this.paths.perApp, this.perAppConfig, redirectTo, log))]);
        this.perAppRun = run;
        this.checkCancelled(gen);
        this.log(`Per-App: ${appRules.filter((r) => r.enabled && r.action === "proxy").length} app(s) go through the VPN; nothing else on this PC was changed`);
        if (this.sites.length && !dnsListen) this.log("Sites on the VPN need Bridge's DNS, which did not start; they keep your normal route", "warn");
        else if (this.sites.length) this.log(`Per-App: ${this.sites.length} site(s) go through the VPN from every app: ${this.sites.join(", ")}`);
      }
      if (settings.mode === "system-proxy" && this.paths.manageSystemProxy !== false) {
        await setSystemProxy(settings.mixedPort);
        this.proxyPort = settings.mixedPort;
      }
      const lan = lanFree ? { addresses: lanAddresses(net.otherTunnels), port: lanPort(settings) } : void 0;
      if (lan) {
        this.log(`Sharing with other devices on this network: ${lan.addresses.length ? lan.addresses.map((a) => `${a}:${lan.port}`).join(", ") : `port ${lan.port}, but this computer has no address on a local network now`} (HTTP and SOCKS5${settings.lanPassword ? ", with a password" : ""})`);
        if (this.paths.manageSystemProxy !== false) void allowLan(this.paths.singBox).then((ok) => ok || this.log("Windows Firewall may stop other devices: allow sing-box if Windows asks, or restart Bridge as administrator", "warn"));
      }
      this.checkCancelled(gen);
      this.resetStats();
      this.handoffIf = tun ? net.otherInterface : void 0;
      this.directSource = tun ? adapterIpv4(net.interfaceAlias) : void 0;
      this.directIps = {};
      this.statsTimer = setInterval(() => void this.pollStats(), 1e3);
      this.setStatus({
        state: "running",
        mode: settings.mode,
        serverId: server.id,
        startedAt: Date.now(),
        otherTunnels: net.otherTunnels.length ? net.otherTunnels : void 0,
        proxyPort: settings.mixedPort,
        lan,
        warp: usesWarp || void 0,
        warpFirefox: usesWarp ? this.wonWarp?.firefox : void 0,
        firefoxPsiphon: usesFirefox ? this.foxPsiphon : void 0,
        ...usesWay || this.warpRelayed ? this.wayStatus() : {},
        emergency: this.emergency ? this.status.emergency : void 0
      });
      this.log(`Connected in ${((Date.now() - began) / 1e3).toFixed(1)} s (${steps.join(", ")})`);
      void this.checkHealth();
      this.healthTimer = setInterval(() => void this.checkHealth(), HEALTH_INTERVAL_MS);
      if (usesWarp && !server.warp?.shared) void this.replaceStarterAccount().then(() => this.addWireguardAccount()).catch((e) => this.log(`Free WARP: ${e instanceof Error ? e.message : e}`, "warn"));
      if (this.warpSlots) this.planSpare(SPARE_AFTER_MS);
      else if (usesWarp) void this.keepSniReserve();
      if (usesFirefox) this.pingFirefoxSoon(gen);
    } catch (e) {
      if (e instanceof Cancelled || gen !== this.startGen || this.status.state !== "starting") {
        if (gen === this.startGen && this.status.state !== "starting") {
          await this.cleanup();
          this.setStatus({ state: "stopped" });
        }
        return;
      }
      await this.cleanup();
      const msg = e instanceof Error ? e.message : String(e);
      this.log(msg, "error");
      this.setStatus({ state: "stopped", error: msg });
      if (msg.startsWith(WARP_NO_WAY)) this.emit("warpFailed");
      throw e;
    }
  }
  /**
   * The test's connections really must take the VPN adapter and leave through the VPN, or the
   * number would be about something else. They show in sing-box's list by their source port.
   */
  async speedTestRoute() {
    const api = this.api;
    if (!api) return "Disconnected during the test";
    const snap = await clashGet(api, "/connections");
    const ours = (snap.connections || []).filter((c) => {
      const port = Number(c.metadata.sourcePort);
      return port >= SPEED_TEST_PORTS.first && port <= SPEED_TEST_PORTS.last;
    });
    if (!ours.length) return "The test did not go through the VPN adapter, so another tool may be routing this traffic";
    return ours.every((c) => c.chains?.includes("proxy")) ? void 0 : "The test did not leave through the VPN server";
  }
  /** Measures the running server: first the way apps reach it (TUN modes), then skipping the adapter. */
  async speedTest(server, onProgress, signal) {
    const settings = this.settings;
    const probePort = this.probePort;
    if (this.status.state !== "running" || !settings || !probePort) throw new Error("Connect first, then run the speed test");
    const result = { core: { usedBytes: 0 }, serverName: server.name, mode: settings.mode, tunStack: settings.tunStack, tunMtu: settings.tunMtu, at: Date.now() };
    if (this.tunUp) {
      const findAddress = async (host) => (await this.resolver.resolve(host))?.ip;
      result.adapter = await runPath(adapterDialer(findAddress), (phase, mbps) => onProgress("adapter", phase, mbps), () => this.speedTestRoute().catch(() => void 0), signal);
      this.log(`Speed test through the VPN adapter (stack ${settings.tunStack}, MTU ${settings.tunMtu || "auto"}): ${speedLine(result.adapter)}`);
    }
    result.core = await runPath(socksDialer(probePort), (phase, mbps) => onProgress("core", phase, mbps), void 0, signal);
    this.log(`Speed test skipping the adapter: ${speedLine(result.core)}`);
    return result;
  }
  /** Finds the largest packet the network carries, toward the VPN server if it answers ping. */
  async findMtu(server) {
    const ip = server && !isWarp(server) ? (await this.resolver.resolve(server.server).catch(() => void 0))?.ip : void 0;
    const running = this.status.state === "running" && this.tunUp;
    const result = await findPathMtu(ip ? [ip, ...MTU_TARGETS] : MTU_TARGETS, running ? this.directSource : void 0);
    this.log(`Largest packet on this network: ${result.pathMtu} bytes (tested against ${result.target === ip ? "the VPN server" : result.target})`);
    return result;
  }
  /** Runs a real request through one outbound ("proxy" = VPN server, "direct" = normal internet). */
  async probe(api, outbound, testUrl) {
    const checkedAt = Date.now();
    try {
      const r = await clashGet(api, `/proxies/${outbound}/delay?timeout=5000&url=${encodeURIComponent(testUrl)}`, 7e3);
      return { ok: true, latency: r.delay, checkedAt };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return { ok: false, error: /timed? ?out|aborted|HTTP (504|408)/i.test(msg.replace(/timeout=\d+/, "")) ? "No response (timeout)" : msg.replace(/^Clash API [^:]+: /, ""), checkedAt };
    }
  }
  /**
   * Direct internet is checked against several Iranian sites at once and the fastest answer
   * counts: from Iran, foreign test URLs (gstatic) often fail or crawl without a VPN, which
   * made the check look broken while the connection was fine.
   */
  async probeDirect(api) {
    const checkedAt = Date.now();
    const times = await Promise.all(
      DIRECT_TEST_HOSTS.map(async (host) => {
        try {
          const found = this.directIps[host] ?? (await this.resolver.resolve(host))?.ip;
          if (!found) throw new Error("no address");
          const ip = this.directIps[host] = found;
          const first = await connectTime(ip, 443, this.directSource);
          return Math.min(first, await connectTime(ip, 443, this.directSource).catch(() => first));
        } catch {
          delete this.directIps[host];
          return void 0;
        }
      })
    );
    const best = times.filter((t) => t !== void 0).sort((a, b) => a - b)[0];
    if (best !== void 0) return { ok: true, latency: best, checkedAt };
    const checks = await Promise.all(DIRECT_TEST_URLS.map((url) => this.probe(api, "direct", url)));
    const ok = checks.filter((c) => c.ok).sort((a, b) => a.latency - b.latency);
    return ok[0] ?? checks[0];
  }
  /** Checks the VPN server and the normal internet, and reports the result in status.health. */
  async checkHealth() {
    const api = this.api;
    if (!api || this.status.state !== "running" || this.checkingHealth) return;
    this.checkingHealth = true;
    try {
      await this.checkHealthOnce(api);
    } finally {
      this.checkingHealth = false;
    }
  }
  checkingHealth = false;
  async checkHealthOnce(api) {
    const testUrl = this.settings?.testUrl || "https://www.gstatic.com/generate_204";
    const last = this.status.health?.internet;
    const direct = !last || Date.now() - last.checkedAt >= DIRECT_CHECK_EVERY_MS || !last.ok;
    const [server, internet] = await Promise.all([this.probe(api, "proxy", testUrl), direct ? this.probeDirect(api) : Promise.resolve(last)]);
    if (this.api !== api || this.status.state !== "running") return;
    const prev = this.status.health?.server;
    if (prev && prev.ok !== server.ok) {
      this.log(server.ok ? `VPN server is responding again (${server.latency} ms)` : `VPN server is not responding: ${server.error}`, server.ok ? "info" : "warn");
    }
    this.setStatus({ ...this.status, health: { server, internet } });
    if (server.ok) for (const t of this.steady) t.heard();
    if (this.emergency) {
      if (server.ok) this.failingSince = void 0;
      else {
        this.failingSince ??= Date.now();
        void this.emergencyFailing();
      }
    }
    if (!this.wonWarp) return;
    if (server.ok) {
      this.failingSince = void 0;
      void this.rememberWarpWay();
    } else {
      this.failingSince ??= Date.now();
      void this.tunnelFailing();
    }
  }
  /**
   * A health check through Free WARP got no answer. That can be the test site, so the tunnel is asked
   * once more by itself; if it is silent too, apps move to the spare, or one is opened at once.
   */
  async tunnelFailing() {
    const won = this.wonWarp;
    if (!won || this.swappingWarp) return;
    const sure = Date.now() - (this.failingSince ?? Date.now()) >= SPARE_AFTER_FAILING_MS;
    if (!sure && await quickPing(won.port, 2500) !== void 0) return;
    if (this.wonWarp !== won || this.status.state !== "running" || this.failingSince === void 0) return;
    if (this.scanningWarp && this.ownSearch) {
      this.log("SNI finder: stopped, because the tunnel in use is not answering");
      this.stopWarpDiagnosis();
    }
    const spare = this.spareWarp;
    if (await this.moveToSpare("the tunnel stopped answering")) return;
    if (spare && this.spareWarp === spare && this.wonWarp === won && !this.swappingWarp && this.status.health?.internet?.ok) this.dropSpare("it doesn't answer either");
    if (this.wonWarp === won && !this.spareWarp && this.warpSlots && this.warpSlots.spare === void 0) this.planSpare(0);
  }
  get appRulesDir() {
    return (0, import_node_path5.join)(this.paths.dataDir, "app-rules");
  }
  /**
   * Applies app rule changes to the running core without restarting it: sing-box
   * reloads the rule-set files on its own. Open connections of the affected apps
   * are then closed so those apps reconnect through their new route; nothing else
   * on the system is interrupted.
   */
  async updateAppRules(rules, affectedPaths) {
    writeAppRuleSets(this.appRulesDir, rules);
    if (this.redirect && this.status.state === "running") {
      if (appSlots(rules, Infinity).length > this.redirect.ports.length) return true;
      const log = (text, level) => this.log(text, level);
      await this.perAppRun?.stop();
      this.perAppRun = void 0;
      await startPerApp(this.paths.perApp, this.perAppConfig, { ...this.redirect, rules }, log).then(
        (run) => {
          this.perAppRun = run;
          this.slotPaths = appSlots(rules, this.redirect?.ports.length ?? 1).map((a) => a.path);
          this.log("App list applied to the Per-App driver");
        },
        (e) => this.log(`Per-App: could not apply the app list: ${e instanceof Error ? e.message : e}`, "error")
      );
      return false;
    }
    const api = this.api;
    if (this.status.state !== "running" || !api || !affectedPaths.length) return false;
    await new Promise((r) => setTimeout(r, RULE_RELOAD_DELAY_MS));
    const affected = affectedPaths.map((p) => new RegExp(processPathRegex(p).replace("(?i)", ""), "i"));
    try {
      const snap = await clashGet(api, "/connections");
      const targets = (snap.connections || []).filter((c) => affected.some((re) => re.test(c.metadata.processPath || "")));
      await Promise.all(targets.map((c) => clashDelete(api, `/connections/${encodeURIComponent(c.id)}`)));
      if (targets.length) this.log(`App rules updated, reconnecting ${targets.length} connection(s)`);
    } catch (e) {
      this.log(`Could not reset app connections: ${e instanceof Error ? e.message : e}`, "warn");
    }
    return false;
  }
  /**
   * Sets the sites on the VPN. While connected in Per-App mode they apply at once: sing-box reloads
   * the rule-set file, and Windows forgets the addresses it had for them, so apps look them up
   * again (a browser with its own cache may need its tab reopened).
   */
  async setSites(sites) {
    const before = this.sites.join(",");
    this.sites = sites;
    writeSiteRuleSet(this.appRulesDir, siteDomains(sites));
    if (before === sites.join(",") || this.status.state !== "running" || this.status.mode !== "per-app") return;
    await new Promise((r) => setTimeout(r, RULE_RELOAD_DELAY_MS));
    await flushDns();
    this.log(sites.length ? `Sites on the VPN: ${sites.join(", ")}` : "No sites on the VPN");
  }
  /** Bridge's own programs, which the Per-App driver must never hand back to Bridge. */
  ownPrograms() {
    return [process.execPath, this.paths.singBox, this.paths.xray, this.paths.aether, this.paths.psiphon, this.paths.perApp, this.paths.hello, this.paths.free, this.paths.tor, this.paths.lantern, this.paths.tor && (0, import_node_path5.join)((0, import_node_path5.dirname)(this.paths.tor), "lyrebird.exe")].filter((p) => !!p);
  }
  /** The rules bridge-perapp.exe reads. */
  get perAppConfig() {
    return (0, import_node_path5.join)(this.paths.dataDir, "perapp.json");
  }
  /**
   * Resolves the alternates' server names the same careful way as the server in use (never
   * through the VPN itself). Servers that don't resolve within a few seconds are left out.
   */
  async pinAlternates(servers) {
    if (!servers.length) return [];
    const deadline = new Promise((r) => setTimeout(() => r(void 0), 4e3));
    const pinned = await Promise.all(servers.map((s) => Promise.race([this.pinServer(s, true).catch(() => void 0), deadline])));
    const address = (s) => s.engine === "xray" ? xrayServer(s.xray).host : s.outbound.server;
    return pinned.filter((s) => !!s && typeof address(s) === "string" && (0, import_node_net11.isIP)(address(s)) !== 0);
  }
  /** Whether switchServer can move to this server without a restart. */
  canSwitchTo(id) {
    return this.status.state === "running" && this.selectable.has(id);
  }
  /**
   * Moves the VPN to another server that is already in the running config, like v2rayN does:
   * no restart, the adapter and every Direct connection stay as they are. Returns false when the
   * server isn't in the config, and the caller reconnects instead.
   */
  async switchServer(server) {
    const api = this.api;
    if (!api || !this.canSwitchTo(server.id)) return false;
    if (this.status.serverId === server.id) return true;
    if (this.settings?.through && !this.throughPort) return false;
    await clashPut(api, "/proxies/proxy", { name: serverTag(server.id) });
    const testUrl = this.settings?.testUrl || "https://www.gstatic.com/generate_204";
    let check = await this.probe(api, serverTag(server.id), testUrl);
    if (!check.ok) check = await this.probe(api, serverTag(server.id), testUrl);
    if (this.api !== api || this.status.state !== "running") return false;
    if (!check.ok) {
      this.log(`${server.name} did not answer through the running connection (${check.error}), so Bridge connects to it again from the start`, "warn");
      return false;
    }
    this.wonWarp = void 0;
    this.warpSlots = void 0;
    clearTimeout(this.spareTimer);
    const spare = this.spareWarp;
    this.spareWarp = void 0;
    if (spare) {
      this.warpChildren.delete(spare.child);
      void killProcess(spare.child);
    }
    this.leaveFirefox();
    this.log(`Switched to ${server.name} without reconnecting (${check.latency} ms)`);
    await this.setQuic(api, !await carriesTcpOnly(server));
    this.setStatus({ ...this.status, serverId: server.id, health: void 0, exit: void 0, switchedAt: Date.now(), warp: void 0, warpFirefox: void 0, firefoxPsiphon: void 0, hops: void 0, relaysFailed: void 0 });
    void this.checkHealth();
    return true;
  }
  /** Lets QUIC reach the server in use, or has it refused at once when that carries TCP only. */
  async setQuic(api, passes) {
    if (this.redirect) this.redirect.noQuic = !passes;
    this.perAppRun?.setQuic(passes);
    await clashPatch(api, "/configs", { mode: passes ? NORMAL_MODE : TCP_ONLY_MODE }).catch((e) => this.log(`Could not tell sing-box whether QUIC passes: ${e instanceof Error ? e.message : e}`, "warn"));
  }
  async stop() {
    if (this.status.state === "stopped") return;
    this.setStatus({ ...this.status, state: "stopping" });
    await this.cleanup();
    this.log("Disconnected");
    this.setStatus({ state: "stopped" });
  }
  /** Adds the VPN's exit location to the status (looked up by the app shell). */
  setExit(exit) {
    if (this.status.state === "running") this.setStatus({ ...this.status, exit });
  }
  endEmergency() {
    const e = this.emergency;
    this.emergency = void 0;
    if (!e) return;
    clearInterval(e.timer);
    e.port.close();
  }
  async cleanup() {
    this.endEmergency();
    const steady = [...this.steady];
    this.steady.clear();
    await Promise.all(steady.map((t) => t.close()));
    this.warpFirefox = void 0;
    this.foxPsiphon = void 0;
    this.throughPort = void 0;
    void this.firefox.disconnect();
    this.dnsRelay?.stop();
    this.dnsRelay = void 0;
    this.realAdapter = void 0;
    this.probePort = void 0;
    this.wonWarp = void 0;
    if (this.statsTimer) clearInterval(this.statsTimer);
    if (this.healthTimer) clearInterval(this.healthTimer);
    this.statsTimer = this.healthTimer = void 0;
    const handoffIf = this.handoffIf;
    const handedOff = [...this.handoffIps];
    this.handoffIf = void 0;
    this.handoffIps.clear();
    if (handoffIf && handedOff.length) {
      await setHostRoutes(handedOff, handoffIf, false).catch((e) => this.log(`Could not remove the routes to "${handoffIf}": ${e}`, "warn"));
    }
    const usedTun = !!this.child && this.tunUp;
    this.tunUp = false;
    this.selectable.clear();
    this.warpSlots = void 0;
    clearTimeout(this.spareTimer);
    this.spareWarp = void 0;
    this.spareFails = this.spareCuts = 0;
    this.failingSince = void 0;
    if (this.redirect) {
      this.redirect = void 0;
      this.slotPaths = [];
      const run = this.perAppRun;
      this.perAppRun = void 0;
      await run?.stop().catch((e) => this.log(`Could not stop the Per-App driver: ${e instanceof Error ? e.message : e}`, "warn"));
    }
    if (this.dnsPointed) {
      this.dnsPointed = false;
      await restoreDns().catch((e) => this.log(`Could not give Windows its own DNS back: ${e instanceof Error ? e.message : e}`, "warn"));
    }
    this.watchdog?.kill();
    this.watchdog = void 0;
    if (this.proxyPort !== void 0) {
      await clearSystemProxy(this.proxyPort).catch((e) => this.log(`Could not clear system proxy: ${e}`, "warn"));
      this.proxyPort = void 0;
    }
    const xrayChild = this.xrayChild;
    this.xrayChild = void 0;
    this.xrayServers.clear();
    await killProcess(xrayChild);
    const warpChildren = [...this.warpChildren];
    this.warpChildren.clear();
    await Promise.all(warpChildren.map((c) => killProcess(c)));
    const child = this.child;
    this.child = void 0;
    this.api = void 0;
    await killProcess(child);
    if (usedTun) await flushDns();
  }
  onUnexpectedExit(code) {
    this.log(`sing-box stopped unexpectedly (exit code ${code})`, "error");
    this.child = void 0;
    if (this.tunUp) void flushDns();
    void this.cleanup().then(() => this.setStatus({ state: "stopped", error: "Core stopped unexpectedly, see Logs" }));
  }
  resetStats() {
    this.lastTotals = { up: 0, down: 0, at: Date.now() };
    this.seenConns.clear();
    this.appTotals.clear();
  }
  async pollStats() {
    const api = this.api;
    if (!api) return;
    try {
      const snap = await clashGet(api, "/connections");
      const now = Date.now();
      const secs = Math.max((now - this.lastTotals.at) / 1e3, 1e-3);
      const upSpeed = Math.max(0, (snap.uploadTotal - this.lastTotals.up) / secs);
      const downSpeed = Math.max(0, (snap.downloadTotal - this.lastTotals.down) / secs);
      this.lastTotals = { up: snap.uploadTotal, down: snap.downloadTotal, at: now };
      const live = /* @__PURE__ */ new Map();
      const routes = /* @__PURE__ */ new Map();
      for (const c of snap.connections || []) {
        const slot = c.metadata.type?.match(/\/apps-in-(\d+)$/)?.[1];
        const viaSites = c.metadata.type?.endsWith(`/${SITES_INBOUND}`);
        const path = viaSites ? SITES_TRAFFIC : slot !== void 0 && this.slotPaths[Number(slot)] || c.metadata.processPath || "";
        const outbound = c.chains?.includes("proxy") ? "proxy" : c.chains?.[0];
        if (outbound) routes.set(path, (routes.get(path) || /* @__PURE__ */ new Set()).add(outbound));
        const prev = this.seenConns.get(c.id) || { path, up: 0, down: 0 };
        let app = this.appTotals.get(path);
        if (!app) {
          const name = !path ? "Other / system" : path === SITES_TRAFFIC ? "Sites on VPN" : this.redirect && /\\bridge-perapp\.exe$/i.test(path) ? "Apps on VPN (Per-App driver)" : path.split("\\").pop();
          app = { path, name, upload: 0, download: 0, connections: 0 };
          this.appTotals.set(path, app);
        }
        app.upload += Math.max(0, c.upload - prev.up);
        app.download += Math.max(0, c.download - prev.down);
        this.seenConns.set(c.id, { path, up: c.upload, down: c.download });
        live.set(path, (live.get(path) || 0) + 1);
      }
      if (this.handoffIf) this.handOff(snap.connections || []);
      const liveIds = new Set((snap.connections || []).map((c) => c.id));
      for (const id of this.seenConns.keys()) if (!liveIds.has(id)) this.seenConns.delete(id);
      for (const app of this.appTotals.values()) {
        app.connections = live.get(app.path) || 0;
        const r = routes.get(app.path);
        if (r) app.route = r.size > 1 ? "mixed" : r.has("proxy") ? "vpn" : "direct";
      }
      const stats = {
        upSpeed,
        downSpeed,
        upTotal: snap.uploadTotal,
        downTotal: snap.downloadTotal,
        apps: [...this.appTotals.values()].sort((a, b) => b.upload + b.download - (a.upload + a.download))
      };
      this.emit("stats", stats);
    } catch {
    }
  }
  /** Routes new UDP destinations of "Other VPN" apps straight to the other tool's adapter. */
  handOff(connections) {
    const adapter = this.handoffIf;
    const ips = adapter ? handoffCandidates(connections, this.handoffIps) : [];
    if (!adapter || !ips.length) return;
    for (const ip of ips) this.handoffIps.add(ip);
    setHostRoutes(ips, adapter, true).then(
      () => this.log(`Handed ${ips.length} address(es) of "Other VPN" apps straight to "${adapter}": ${ips.join(", ")}`),
      (e) => this.log(`Could not add routes to "${adapter}": ${e}`, "warn")
    );
  }
  /**
   * Real latency test: starts a separate sing-box with every server as an outbound
   * and asks each one to fetch the test URL. Returns ms per server id, -1 on failure.
   */
  async testLatency(servers, testUrl, opts = {}) {
    const { workers = 8, timeoutMs = 6e3, name = "latency-test", quiet = false, tries = 2 } = opts;
    const results = /* @__PURE__ */ new Map();
    servers = servers.filter((s) => !isWarp(s) && !isWay(s));
    if (!servers.length) return results;
    const configFile = (0, import_node_path5.join)(this.paths.dataDir, `${name}.json`);
    const workDir = (0, import_node_path5.join)(this.paths.dataDir, name);
    (0, import_node_fs8.mkdirSync)(workDir, { recursive: true });
    const lookups = /* @__PURE__ */ new Map();
    const isXray = (s) => s.engine === "xray";
    for (const s of servers) if (isXray(s) && !s.xray) results.set(s.id, -1);
    let testable = await Promise.all(
      servers.filter((s) => !isXray(s) || s.xray).map((s) => {
        if (isXray(s)) return s;
        const key = String(s.outbound.server);
        if (!lookups.has(key)) lookups.set(key, this.pinAddress(s, true));
        return lookups.get(key).then((p) => ({ ...s, outbound: withServerIp(s.outbound, String(p.outbound.server)) }));
      })
    );
    let xrayTest;
    const xrayEntries = [];
    for (const s of testable.filter(isXray)) xrayEntries.push({ id: s.id, port: await freePort(), outbound: await this.pinXray(s.xray, true) });
    if (xrayEntries.length) {
      try {
        xrayTest = await this.launchXray(xrayEntries, `xray-${name}`, this.realAdapter);
        const ports = new Map(xrayEntries.map((e) => [e.id, e.port]));
        testable = testable.map((s) => ports.has(s.id) ? { ...s, outbound: socksOutbound(ports.get(s.id)) } : s);
      } catch (e) {
        this.log(`Latency test: Xray servers skipped (${e instanceof Error ? e.message : e})`, "warn");
        for (const s of testable.filter(isXray)) results.set(s.id, -1);
        testable = testable.filter((s) => !isXray(s));
      }
    }
    let child;
    let api = { port: 0, secret: "" };
    while (!child && testable.length) {
      api = { port: await freePort(), secret: (0, import_node_crypto6.randomUUID)() };
      (0, import_node_fs8.writeFileSync)(configFile, JSON.stringify(buildTestConfig(testable, api), null, 2));
      let fatal = "";
      try {
        child = await launch(this.paths.singBox, configFile, workDir, api, (line, isErr) => {
          if (/FATAL/.test(line)) fatal = line;
          if (!quiet && isErr && /ERROR|FATAL/.test(line)) this.coreLine(line, true);
        });
      } catch (e) {
        const index = Number(fatal.match(/outbound\[(\d+)\]/)?.[1]) - 1;
        const bad = testable[index];
        if (!bad) throw e;
        if (!quiet) this.log(`Latency test: skipping "${bad.name}" (${fatal.replace(/^.*?outbound\[\d+\]:\s*/, "")})`, "warn");
        results.set(bad.id, -1);
        testable = testable.filter((s) => s !== bad);
      }
    }
    if (!child) {
      await killProcess(xrayTest);
      return results;
    }
    try {
      const queue = [...testable];
      const worker = async () => {
        for (let s = queue.shift(); s; s = queue.shift()) {
          const id = s.id;
          const once = () => clashGet(api, `/proxies/${encodeURIComponent(id)}/delay?timeout=${timeoutMs}&url=${encodeURIComponent(testUrl)}`, timeoutMs + 2e3).then(
            (r) => r.delay,
            () => void 0
          );
          const first = await once();
          const second = tries > 1 ? await once() : void 0;
          const ok = [first, second].filter((ms) => ms !== void 0);
          results.set(id, ok.length ? Math.min(...ok) : -1);
        }
      };
      await Promise.all(Array.from({ length: Math.min(workers, testable.length) }, worker));
    } finally {
      await killProcess(child);
      await killProcess(xrayTest);
    }
    return results;
  }
};

// src/main/cloudflarecdn.ts
var CLOUDFLARE_ADDRESS = "188.114.98.0";
var TLS_PORTS = /* @__PURE__ */ new Set(["443", "2053", "2083", "2087", "2096", "8443"]);
var HTTP_PORTS = /* @__PURE__ */ new Set(["80", "8080", "8880", "2052", "2082", "2086", "2095"]);
var TRANSPORTS = /* @__PURE__ */ new Set(["ws", "websocket", "httpupgrade", "xhttp", "splithttp", "grpc"]);
var DROPPED = /* @__PURE__ */ new Set(["allowinsecure", "insecure", "skip-cert-verify", "fm", "dialmode", "ech", "echoutbound", "fp", "cs", "pqv"]);
var CLOUDFLARE_FRAGMENT = JSON.stringify({ tcp: [{ type: "fragment", settings: { packets: "tlshello", length: "100-200", delay: "1" } }] });
function toCloudflare(link) {
  const scheme = link.slice(0, link.indexOf("://")).toLowerCase();
  if (scheme !== "vless" && scheme !== "trojan") return void 0;
  let url;
  try {
    url = new URL(`http${link.slice(link.indexOf("://"))}`);
  } catch {
    return void 0;
  }
  const params = /* @__PURE__ */ new Map();
  for (const [k, v] of url.searchParams) params.set(k.toLowerCase(), v);
  const security = (params.get("security") ?? "").toLowerCase();
  const transport = (params.get("type") ?? "tcp").toLowerCase();
  const host = (params.get("host") ?? "").split(",")[0].trim();
  const port = url.port || (security === "tls" ? "443" : "80");
  if (!url.username || !host || !TRANSPORTS.has(transport) || !["", "tls", "none"].includes(security)) return void 0;
  if (TLS_PORTS.has(port) ? security !== "tls" : !HTTP_PORTS.has(port) || security === "tls") return void 0;
  const out = new URLSearchParams();
  for (const [k, v] of params) if (!DROPPED.has(k) && !["security", "sni", "alpn", "host"].includes(k)) out.set(k, v);
  out.set("security", "tls");
  out.set("host", host);
  out.set("sni", host);
  out.set("fp", "chrome");
  if (transport === "ws" || transport === "websocket" || transport === "httpupgrade") out.set("alpn", "http/1.1");
  else if (params.get("alpn")) out.set("alpn", params.get("alpn"));
  const name = link.includes("#") ? link.slice(link.indexOf("#")) : "";
  return `${scheme}://${url.username}@${CLOUDFLARE_ADDRESS}:443?${out}${name}`;
}
function cloudflareKey(link) {
  return link.split("#")[0];
}
function withFragment(link) {
  const [body, name = ""] = link.split("#");
  return `${body}&fm=${encodeURIComponent(CLOUDFLARE_FRAGMENT)}${name ? `#${name}` : ""}`;
}

// src/main/store.ts
var DEFAULT_SETTINGS = {
  mode: "per-app",
  bypassIran: true,
  mixedPort: 2080,
  lanShare: false,
  lanPassword: "",
  testUrl: "https://www.gstatic.com/generate_204",
  strictRoute: true,
  dnsMode: "fakeip",
  tunStack: "mixed",
  tunMtu: 0,
  logLevel: "info",
  autoPing: true,
  cutoffWays: false,
  autoServer: false,
  showInDiscord: true,
  language: "en",
  buttonStyle: "dashboard",
  warpPsiphon: "",
  through: "",
  settingsVersion: 4
};

// scripts/collect-configs.ts
var TEST_MAX = Number(arg("--test-max") ?? 1500);
var KEEP_MAX = Number(arg("--keep-max") ?? 300);
var CF_TEST_MAX = Number(arg("--cf-test-max") ?? 6e3);
var CF_KEEP_MAX = Number(arg("--cf-keep-max") ?? 150);
var KEEP_MIN = Number(arg("--keep-min") ?? 20);
var LINK = /(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic):\/\/[^\s<>"']+/g;
function arg(name) {
  const i = process.argv.indexOf(name);
  return i < 0 ? void 0 : process.argv[i + 1];
}
async function getText(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(3e4), headers: { "User-Agent": "Mozilla/5.0" } });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}
var unescapeHtml = (s) => s.replace(/&amp;/g, "&").replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n))).replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)));
function linksInChannelPage(html) {
  return (html.match(LINK) ?? []).map(unescapeHtml);
}
async function fromChannels(names) {
  const queue = [...names];
  const links = [];
  let answered = 0;
  await Promise.all(
    Array.from({ length: 6 }, async () => {
      for (let name = queue.shift(); name; name = queue.shift()) {
        const found = await getText(`https://t.me/s/${encodeURIComponent(name)}`).then(linksInChannelPage, () => void 0);
        if (found) answered++;
        links.push(...found ?? []);
      }
    })
  );
  return { links, answered };
}
function withName(link, name) {
  if (!link.startsWith("vmess://")) return `${link.split("#")[0]}#${encodeURIComponent(name)}`;
  const body = JSON.parse(decodeBase64(link.slice("vmess://".length)));
  return `vmess://${Buffer.from(JSON.stringify({ ...body, ps: name }), "utf8").toString("base64")}`;
}
function firstXhttp(kept) {
  const isX = (k) => /[?&]type=xhttp/i.test(k.server.link) || /"net"\s*:\s*"xhttp"/i.test(k.server.link);
  return [...kept.filter(isX), ...kept.filter((k) => !isX(k))];
}
function spread(kept) {
  const per = /* @__PURE__ */ new Map();
  return kept.filter((k) => {
    const m = /^(\d+\.\d+\.\d+)\.\d+$/.exec(k.server.server);
    const net = m ? m[1] : k.server.server.toLowerCase();
    const n = per.get(net) ?? 0;
    per.set(net, n + 1);
    return n < 3;
  });
}
async function main() {
  const started = Date.now();
  const cores = arg("--cores") ?? (0, import_node_path6.join)(__dirname, "cores");
  const out = arg("--out") ?? process.cwd();
  const channelFile = arg("--channels");
  const names = channelFile && (0, import_node_fs9.existsSync)(channelFile) ? (0, import_node_fs9.readFileSync)(channelFile, "utf8").split(/\r?\n/).map((l) => l.trim()).filter((l) => /^[A-Za-z0-9_]{4,40}$/.test(l)) : [];
  const fromLists = (await fetchPublicLinks(getText, (t) => console.log(t), [...PUBLIC_SOURCE_LISTS, ...COLLECTOR_EXTRA_LISTS])).links;
  const channels = await fromChannels(names);
  const all = [.../* @__PURE__ */ new Set([...channels.links, ...fromLists])];
  console.log(`${fromLists.length} links from lists, ${channels.links.length} from ${channels.answered} of ${names.length} channels, ${all.length} different`);
  const candidates = choosePublicCandidates(all, /* @__PURE__ */ new Set(), TEST_MAX);
  console.log(`${candidates.length} candidates after the filters`);
  const converted = /* @__PURE__ */ new Map();
  for (const link of all) {
    const cf = toCloudflare(link);
    if (cf && !converted.has(cloudflareKey(cf))) converted.set(cloudflareKey(cf), cf);
  }
  const cfCandidates = [...converted.values()].sort(() => Math.random() - 0.5).flatMap((link) => {
    try {
      const s = parseLink(link);
      return publicRefusal(s) ? [] : [s];
    } catch {
      return [];
    }
  }).slice(0, CF_TEST_MAX);
  console.log(`${converted.size} configs behind Cloudflare, ${cfCandidates.length} of them tested`);
  const dataDir = (0, import_node_fs9.mkdtempSync)((0, import_node_path6.join)((0, import_node_os4.tmpdir)(), "bridge-collect-"));
  const core = new Core({ singBox: (0, import_node_path6.join)(cores, "sing-box.exe"), xray: (0, import_node_path6.join)(cores, "xray.exe"), rulesDir: (0, import_node_path6.join)(cores, "rules"), dataDir });
  core.on("log", (l) => /^Public configs/.test(l.text) && console.log(l.text));
  const kept = spread(firstXhttp(await core.checkPublicConfigs(candidates, DEFAULT_SETTINGS.testUrl, Math.round(KEEP_MAX * 1.3)))).slice(0, KEEP_MAX);
  const cfKept = await core.checkPublicConfigs(cfCandidates, DEFAULT_SETTINGS.testUrl, CF_KEEP_MAX);
  await core.stop().catch(() => void 0);
  (0, import_node_fs9.rmSync)(dataDir, { recursive: true, force: true });
  const seconds = Math.round((Date.now() - started) / 1e3);
  console.log(`${kept.length} kept and ${cfKept.length} behind Cloudflare in ${seconds} s`);
  if (kept.length < KEEP_MIN) throw new Error(`Only ${kept.length} configs passed; keeping the previous list`);
  const links = kept.map((k, i) => withName(k.server.link, `Bridge ${i + 1}`));
  (0, import_node_fs9.mkdirSync)(out, { recursive: true });
  (0, import_node_fs9.writeFileSync)((0, import_node_path6.join)(out, "clean.txt"), `${links.join("\n")}
`);
  const cfLinks = cfKept.flatMap((k, i) => [withName(k.server.link, `Bridge CF ${i + 1}`), withName(withFragment(k.server.link), `Bridge CF ${i + 1} F`)]);
  if (cfLinks.length) (0, import_node_fs9.writeFileSync)((0, import_node_path6.join)(out, "cloudflare.txt"), `${cfLinks.join("\n")}
`);
  const count = (protocol) => kept.filter((k) => k.server.protocol === protocol).length;
  (0, import_node_fs9.writeFileSync)(
    (0, import_node_path6.join)(out, "stats.json"),
    `${JSON.stringify({ updatedAt: (/* @__PURE__ */ new Date()).toISOString(), collected: all.length, tested: candidates.length, kept: kept.length, cloudflare: cfKept.length, cloudflareFound: converted.size, vless: count("vless"), trojan: count("trojan"), vmess: count("vmess"), shadowsocks: count("shadowsocks"), hysteria2: count("hysteria2"), tuic: count("tuic"), channelsAnswered: channels.answered, seconds }, null, 2)}
`
  );
}
void main().then(
  () => process.exit(0),
  (e) => {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  }
);
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  linksInChannelPage,
  withName
});
