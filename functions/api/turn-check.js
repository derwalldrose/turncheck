const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Content-Type': 'application/json; charset=utf-8',
};

const MAGIC = new Uint8Array([0x21, 0x12, 0xa4, 0x42]);
const MT = {
  ALLOC_REQ: 0x0003,
  ALLOC_OK: 0x0103,
  ALLOC_ERR: 0x0113,
  PERM_REQ: 0x0008,
  PERM_OK: 0x0108,
  CONN_REQ: 0x000a,
  CONN_OK: 0x010a,
  BIND_REQ: 0x000b,
  BIND_OK: 0x010b,
};
const AT = {
  USER: 0x0006,
  MI: 0x0008,
  ERR: 0x0009,
  PEER: 0x0012,
  REALM: 0x0014,
  NONCE: 0x0015,
  TRANSPORT: 0x0019,
  CONNID: 0x002a,
  SOFTWARE: 0x8022,
};

const VERIFY_HOST = 'api.ipapi.is';
const VERIFY_PORT = 443;
const DEFAULT_TIMEOUT_MS = 8000;
const MAX_TARGETS = 30;
const CHUNK_SIZE = 5;
const enc = new TextEncoder();
const dec = new TextDecoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: CORS_HEADERS });
}

export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const raw = (url.searchParams.get('target') || url.searchParams.get('targets') || url.searchParams.get('turn') || '').trim();
  if (!raw) {
    return json({
      success: true,
      usage: {
        get_single: '/api/turn-check?target=139.55.195.130:3478',
        get_batch: '/api/turn-check?targets=139.55.195.130:3478,test:test@139.55.195.130:3478',
        post_json: { targets: ['139.55.195.130:3478', 'test:test@139.55.195.130:3478'] },
      },
      max_targets: MAX_TARGETS,
      mode: 'chunked-sequential',
      chunk_size: CHUNK_SIZE,
    });
  }
  return await runTargets(splitTargets(raw));
}

export async function onRequestPost(context) {
  let body = {};
  try {
    body = await context.request.json();
  } catch {}
  const targets = Array.isArray(body?.targets)
    ? body.targets
    : typeof body?.targets === 'string'
      ? splitTargets(body.targets)
      : typeof body?.target === 'string'
        ? splitTargets(body.target)
        : [];
  if (!targets.length) return json({ success: false, error: '缺少 targets 数组或 target 字符串' }, 400);
  return await runTargets(targets);
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

function splitTargets(raw) {
  return [...new Set(String(raw)
    .split(/[\n,]+/)
    .map(v => v.trim())
    .filter(Boolean))]
    .slice(0, MAX_TARGETS);
}

function chunkArray(arr, size) {
  const chunks = [];
  for (let i = 0; i < arr.length; i += size) chunks.push(arr.slice(i, i + size));
  return chunks;
}

async function runTargets(rawTargets) {
  let verifyIP;
  try {
    verifyIP = await resolveIPv4(VERIFY_HOST);
  } catch (err) {
    return json({ success: false, error: err?.message || String(err) }, 500);
  }
  if (!verifyIP) return json({ success: false, error: `无法解析验证主机 ${VERIFY_HOST}` }, 500);

  const parsed = [];
  const rejected = [];
  for (const raw of rawTargets) {
    try {
      parsed.push(parseTarget(raw));
    } catch (err) {
      rejected.push({ target: raw, ok: false, reason: err?.message || String(err) });
    }
  }

  const results = [];
  const chunks = chunkArray(parsed, CHUNK_SIZE);
  for (const chunk of chunks) {
    for (const target of chunk) {
      results.push(await testTurn(target, verifyIP));
    }
  }
  results.push(...rejected);

  return json({
    success: true,
    verify_host: VERIFY_HOST,
    verify_ip: verifyIP,
    mode: 'chunked-sequential',
    chunk_size: CHUNK_SIZE,
    chunk_count: chunks.length,
    count: results.length,
    ok_count: results.filter(r => r.ok).length,
    fail_count: results.filter(r => !r.ok).length,
    results,
  }, 200);
}

function parseTarget(input) {
  const value = input.trim();
  let auth = '';
  let hostPort = value;
  const at = value.lastIndexOf('@');
  if (at >= 0) {
    auth = value.slice(0, at);
    hostPort = value.slice(at + 1);
  }
  const { host, port } = splitHostPort(hostPort);
  let username = '';
  let password = '';
  if (auth) {
    const i = auth.indexOf(':');
    if (i < 0) throw new Error('认证格式必须是 user:pass@host:port');
    username = auth.slice(0, i);
    password = auth.slice(i + 1);
  }
  if (!host) throw new Error('缺少 TURN 主机');
  if (!port || port < 1 || port > 65535) throw new Error('TURN 端口无效');
  return { raw: input, host, port, username, password, hasAuth: !!auth };
}

function splitHostPort(input) {
  if (input.startsWith('[')) {
    const end = input.indexOf(']');
    if (end < 0 || input[end + 1] !== ':') throw new Error('IPv6 格式应为 [addr]:port');
    return { host: input.slice(1, end), port: Number(input.slice(end + 2)) };
  }
  const idx = input.lastIndexOf(':');
  if (idx < 0) return { host: input, port: 3478 };
  return { host: input.slice(0, idx), port: Number(input.slice(idx + 1)) };
}

function cat(...chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function stunAttr(type, value) {
  const pad = (4 - (value.length % 4)) % 4;
  const out = new Uint8Array(4 + value.length + pad);
  const dv = new DataView(out.buffer);
  dv.setUint16(0, type);
  dv.setUint16(2, value.length);
  out.set(value, 4);
  return out;
}

function stunMsg(type, tid, attrs) {
  const body = cat(...attrs);
  const head = new Uint8Array(20);
  const dv = new DataView(head.buffer);
  dv.setUint16(0, type);
  dv.setUint16(2, body.length);
  head.set(MAGIC, 4);
  head.set(tid, 8);
  return cat(head, body);
}

function randTid() {
  return crypto.getRandomValues(new Uint8Array(12));
}

function parseStun(data) {
  if (data.length < 20) return null;
  for (let i = 0; i < 4; i++) if (data[4 + i] !== MAGIC[i]) return null;
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const msgLen = dv.getUint16(2);
  const attrs = {};
  for (let o = 20; o + 4 <= 20 + msgLen && o + 4 <= data.length;) {
    const t = dv.getUint16(o);
    const l = dv.getUint16(o + 2);
    if (o + 4 + l > data.length) break;
    attrs[t] = data.slice(o + 4, o + 4 + l);
    o += 4 + l + ((4 - (l % 4)) % 4);
  }
  return { type: dv.getUint16(0), attrs };
}

function parseErrCode(value) {
  return value?.length >= 4 ? ((value[2] & 0x07) * 100 + value[3]) : 0;
}

async function md5Bytes(text) {
  return new Uint8Array(await crypto.subtle.digest('MD5', enc.encode(text)));
}

async function addIntegrity(msg, key) {
  const copied = new Uint8Array(msg);
  const dv = new DataView(copied.buffer);
  dv.setUint16(2, dv.getUint16(2) + 24);
  const cryptoKey = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, copied));
  return cat(copied, stunAttr(AT.MI, sig));
}

async function signMsgMaybe(msg, key) {
  return key ? addIntegrity(msg, key) : msg;
}

function xorPeer(ip, port) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) {
    throw new Error(`当前脚本仅支持 IPv4 peer，得到: ${ip}`);
  }
  const out = new Uint8Array(8);
  out[1] = 1;
  new DataView(out.buffer).setUint16(2, port ^ 0x2112);
  for (let i = 0; i < 4; i++) out[4 + i] = parts[i] ^ MAGIC[i];
  return out;
}

async function resolveIPv4(host) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return host;
  const resp = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
    headers: { accept: 'application/dns-json' },
  }).then(r => r.json()).catch(() => null);
  return resp?.Answer?.find(a => a.type === 1)?.data || null;
}

async function lookupIpInfo(ip) {
  const data = await fetch(`https://api.ipapi.is/?q=${encodeURIComponent(ip)}`, {
    headers: { accept: 'application/json' },
  }).then(r => r.json()).catch(() => null);
  if (!data || typeof data !== 'object') return null;
  return {
    ip: data.ip || ip,
    country: data.location?.country || data.country || '',
    country_code: data.location?.country_code || data.country_code || '',
    region: data.location?.state || data.region || '',
    city: data.location?.city || data.city || '',
    timezone: data.location?.timezone || data.timezone || '',
    asn: data.asn?.asn || data.company?.asn || '',
    asn_org: data.asn?.org || data.company?.name || '',
    company_name: data.company?.name || '',
    company_type: data.company?.type || '',
    is_datacenter: data.is_datacenter ?? null,
    is_mobile: data.is_mobile ?? null,
    is_proxy: data.is_proxy ?? null,
    is_vpn: data.is_vpn ?? null,
    is_tor: data.is_tor ?? null,
    raw: data,
  };
}

async function openStunConn(host, port) {
  const mod = await import('cloudflare:sockets');
  const socket = mod.connect({ hostname: host, port });
  await withTimeout(socket.opened, DEFAULT_TIMEOUT_MS, '连接 TURN 超时');
  return socket;
}

async function withTimeout(promise, ms, label) {
  return await Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error(label)), ms)),
  ]);
}

async function readStun(reader, carry) {
  let buf = carry || new Uint8Array(0);
  while (buf.length < 20) {
    const { done, value } = await withTimeout(reader.read(), DEFAULT_TIMEOUT_MS, '读取 STUN 头超时');
    if (done) throw new Error('TURN 连接提前关闭');
    buf = cat(buf, new Uint8Array(value));
  }
  const size = 20 + ((buf[2] << 8) | buf[3]);
  while (buf.length < size) {
    const { done, value } = await withTimeout(reader.read(), DEFAULT_TIMEOUT_MS, '读取 STUN 消息超时');
    if (done) throw new Error('TURN 连接在消息未完整前关闭');
    buf = cat(buf, new Uint8Array(value));
  }
  return [parseStun(buf.subarray(0, size)), buf.length > size ? buf.subarray(size) : null];
}

async function writeAll(writer, data) {
  await withTimeout(writer.write(data), DEFAULT_TIMEOUT_MS, '写入 TURN 超时');
}

async function testTurn(target, verifyIP) {
  const report = {
    target: target.raw,
    turn: `${target.host}:${target.port}`,
    ok: false,
    auth: target.hasAuth ? 'provided' : 'none',
    software: '',
    tcp_relay: false,
    ip_info: null,
    reason: '',
  };

  let ctrl;
  let dataSock;
  let ctrlReader;
  let ctrlWriter;
  let dataReader;
  let dataWriter;

  try {
    ctrl = await openStunConn(target.host, target.port);
    ctrlReader = ctrl.readable.getReader();
    ctrlWriter = ctrl.writable.getWriter();

    const transport = new Uint8Array([6, 0, 0, 0]);
    await writeAll(ctrlWriter, stunMsg(MT.ALLOC_REQ, randTid(), [stunAttr(AT.TRANSPORT, transport)]));

    let extra = null;
    let msg;
    [msg, extra] = await readStun(ctrlReader, extra);
    if (!msg) throw new Error('未解析到 TURN Allocate 响应');
    report.software = decodeMaybe(msg.attrs[AT.SOFTWARE]);

    let key = null;
    let authAttrs = [];

    if (msg.type === MT.ALLOC_ERR && parseErrCode(msg.attrs[AT.ERR]) === 401) {
      if (!target.hasAuth) {
        report.reason = 'TURN 需要认证，但未提供 user:pass';
        return report;
      }
      const realm = decodeMaybe(msg.attrs[AT.REALM]);
      const nonce = msg.attrs[AT.NONCE];
      if (!realm || !nonce) {
        report.reason = 'TURN 返回 401，但缺少 realm/nonce';
        return report;
      }
      key = await md5Bytes(`${target.username}:${realm}:${target.password}`);
      authAttrs = [
        stunAttr(AT.USER, enc.encode(target.username)),
        stunAttr(AT.REALM, enc.encode(realm)),
        stunAttr(AT.NONCE, nonce),
      ];
      const alloc = await signMsgMaybe(stunMsg(MT.ALLOC_REQ, randTid(), [stunAttr(AT.TRANSPORT, transport), ...authAttrs]), key);
      await writeAll(ctrlWriter, alloc);
      [msg, extra] = await readStun(ctrlReader, extra);
      if (!msg || msg.type !== MT.ALLOC_OK) {
        report.reason = msg?.type === MT.ALLOC_ERR ? `认证后 Allocate 失败，错误码 ${parseErrCode(msg.attrs[AT.ERR])}` : '认证后 Allocate 失败';
        return report;
      }
      report.auth = 'accepted';
    } else if (msg.type === MT.ALLOC_OK) {
      report.auth = 'not_required';
    } else {
      report.reason = msg.type === MT.ALLOC_ERR ? `Allocate 失败，错误码 ${parseErrCode(msg.attrs[AT.ERR])}` : '非预期 Allocate 响应';
      return report;
    }

    const peer = stunAttr(AT.PEER, xorPeer(verifyIP, VERIFY_PORT));
    const permReq = await signMsgMaybe(stunMsg(MT.PERM_REQ, randTid(), [peer, ...authAttrs]), key);
    await writeAll(ctrlWriter, permReq);

    [msg, extra] = await readStun(ctrlReader, extra);
    if (!msg || msg.type !== MT.PERM_OK) {
      report.reason = msg?.type === MT.ALLOC_ERR ? `CreatePermission 失败，错误码 ${parseErrCode(msg.attrs[AT.ERR])}` : 'CreatePermission 未成功';
      return report;
    }

    const connReq = await signMsgMaybe(stunMsg(MT.CONN_REQ, randTid(), [peer, ...authAttrs]), key);
    await writeAll(ctrlWriter, connReq);

    [msg, extra] = await readStun(ctrlReader, extra);
    if (!msg || msg.type !== MT.CONN_OK || !msg.attrs[AT.CONNID]) {
      report.reason = msg?.type === MT.ALLOC_ERR ? `Connect 失败，错误码 ${parseErrCode(msg.attrs[AT.ERR])}` : 'TURN 无法建立到验证目标的 TCP relay';
      return report;
    }

    dataSock = await openStunConn(target.host, target.port);
    dataReader = dataSock.readable.getReader();
    dataWriter = dataSock.writable.getWriter();

    const bindReq = await signMsgMaybe(stunMsg(MT.BIND_REQ, randTid(), [stunAttr(AT.CONNID, msg.attrs[AT.CONNID]), ...authAttrs]), key);
    await writeAll(dataWriter, bindReq);
    let dataExtra = null;
    [msg, dataExtra] = await readStun(dataReader, dataExtra);
    if (!msg || msg.type !== MT.BIND_OK) {
      report.reason = 'ConnectionBind 失败';
      return report;
    }

    report.ok = true;
    report.tcp_relay = true;
    report.reason = 'TURN TCP relay 可用';
    if (dataExtra?.length) report.note = `data channel bind 后附带 ${dataExtra.length} 字节额外数据`;
    report.ip_info = await lookupIpInfo(target.host);
    return report;
  } catch (err) {
    report.reason = err?.message || String(err);
    return report;
  } finally {
    try { ctrlReader?.releaseLock(); } catch {}
    try { ctrlWriter?.releaseLock(); } catch {}
    try { dataReader?.releaseLock(); } catch {}
    try { dataWriter?.releaseLock(); } catch {}
    try { ctrl?.close?.(); } catch {}
    try { dataSock?.close?.(); } catch {}
  }
}

function decodeMaybe(bytes) {
  return bytes?.length ? dec.decode(bytes) : '';
}
