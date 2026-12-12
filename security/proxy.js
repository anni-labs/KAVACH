/**
 * Reverse-Proxy Trust, Forwarded-Header Validation, Host Allowlist,
 * HTTPS Enforcement & Origin / Fetch-Metadata Validation for KAVACH v4.0.
 */

import net from 'node:net';

const HOST_REGEX =
  /^(?:\[[0-9a-f:]+\]|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)(?::\d{1,5})?$/i;

function normalizeIp(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (s.startsWith('::ffff:')) {
    const v4 = s.slice(7);
    if (net.isIPv4(v4)) return v4;
  }
  return s;
}

function ipToBigInt(ip) {
  const norm = normalizeIp(ip);
  const ver = net.isIP(norm);
  if (ver === 4) {
    return {
      version: 4,
      value: norm.split('.').reduce((acc, oct) => (acc << 8n) + BigInt(Number(oct)), 0n)
    };
  }
  if (ver === 6) {
    const [head, tail] = norm.split('::');
    const headParts = head ? head.split(':') : [];
    const tailParts = tail !== undefined ? tail.split(':').filter(Boolean) : [];
    const missing = 8 - (headParts.length + tailParts.length);
    if (missing < 0) return null;
    const full = [...headParts, ...new Array(missing).fill('0'), ...tailParts];
    if (full.length !== 8) return null;
    let val = 0n;
    for (const part of full) {
      val = (val << 16n) + BigInt(parseInt(part || '0', 16));
    }
    return { version: 6, value: val };
  }
  return null;
}

function parseCidrMatcher(cidrOrIp) {
  const raw = String(cidrOrIp || '').trim();
  if (!raw) return null;
  const [ipPart, prefixStr] = raw.split('/');
  const parsed = ipToBigInt(ipPart);
  if (!parsed) return null;
  const maxBits = parsed.version === 4 ? 32 : 128;
  const prefix = prefixStr === undefined ? maxBits : Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) return null;
  const shift = BigInt(maxBits - prefix);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(maxBits)) - 1n) ^ ((1n << shift) - 1n);
  const network = parsed.value & mask;
  return (candidateIp) => {
    const cand = ipToBigInt(candidateIp);
    if (!cand || cand.version !== parsed.version) return false;
    return (cand.value & mask) === network;
  };
}

const LOOPBACK_MATCHERS = ['127.0.0.0/8', '::1'].map(parseCidrMatcher);
const PRIVATE_MATCHERS = [
  '127.0.0.0/8',
  '::1',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '172.16.0.0/12',
  '192.168.0.0/16',
  'fc00::/7',
  'fe80::/10'
].map(parseCidrMatcher);

export function parseProxyConfig(options = {}) {
  const env = options.env || process.env;
  const isRailway = Boolean(
    env.RAILWAY_ENVIRONMENT || env.RAILWAY_PROJECT_ID || env.RAILWAY_PUBLIC_DOMAIN
  );
  const isProduction = Boolean(options.isProduction ?? options.production ?? env.NODE_ENV === 'production');

  const rawTrust =
    options.trustProxy !== undefined
      ? options.trustProxy
      : env.TRUST_PROXY !== undefined
      ? env.TRUST_PROXY
      : isRailway
      ? 'private'
      : 'false';

  let trustMode = 'none';
  let customMatchers = [];

  if (rawTrust === true || rawTrust === 'true' || rawTrust === '1') {
    trustMode = 'private';
  } else if (rawTrust === false || rawTrust === 'false' || rawTrust === '0' || rawTrust === '') {
    trustMode = 'none';
  } else if (rawTrust === 'loopback') {
    trustMode = 'loopback';
  } else if (rawTrust === 'private') {
    trustMode = 'private';
  } else if (rawTrust === 'any') {
    if (isProduction) {
      throw new Error('TRUST_PROXY=any is forbidden when NODE_ENV=production; specify private, loopback, or explicit proxy CIDRs.');
    }
    trustMode = 'any';
  } else {
    const entries = Array.isArray(rawTrust)
      ? rawTrust
      : String(rawTrust)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
    customMatchers = entries.map(parseCidrMatcher).filter(Boolean);
    if (entries.length > 0 && customMatchers.length !== entries.length) {
      throw new Error('Invalid IP/CIDR entry in TRUST_PROXY configuration.');
    }
    trustMode = customMatchers.length ? 'custom' : 'none';
  }

  const rawAllowedHosts =
    options.allowedHosts !== undefined
      ? options.allowedHosts
      : env.ALLOWED_HOSTS || env.RAILWAY_PUBLIC_DOMAIN || '';
  const allowedHosts = new Set(
    (Array.isArray(rawAllowedHosts) ? rawAllowedHosts : String(rawAllowedHosts).split(','))
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
  for (const h of allowedHosts) {
    if (!isValidHostHeader(h)) {
      throw new Error(`Invalid hostname in ALLOWED_HOSTS: ${h}`);
    }
  }

  const rawAllowedOrigins =
    options.allowedOrigins !== undefined
      ? options.allowedOrigins
      : env.ALLOWED_ORIGINS ||
        (isRailway && env.RAILWAY_PUBLIC_DOMAIN ? `https://${env.RAILWAY_PUBLIC_DOMAIN}` : '');
  const allowedOrigins = new Set(
    (Array.isArray(rawAllowedOrigins) ? rawAllowedOrigins : String(rawAllowedOrigins).split(','))
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
  const enforceHttps =
    options.enforceHttps !== undefined
      ? Boolean(options.enforceHttps)
      : isProduction && env.ENFORCE_HTTPS !== 'false';

  for (const o of allowedOrigins) {
    let u;
    try {
      u = new URL(o);
    } catch {
      throw new Error(`Invalid origin URL in ALLOWED_ORIGINS: ${o}`);
    }
    if (u.origin.toLowerCase() !== o || (enforceHttps && isProduction && u.protocol !== 'https:')) {
      throw new Error(`Unsafe or malformed ALLOWED_ORIGINS entry: ${o}`);
    }
  }

  if (isProduction && (allowedHosts.size === 0 || allowedOrigins.size === 0)) {
    throw new Error(
      'Production configuration requires explicit ALLOWED_HOSTS and ALLOWED_ORIGINS (or RAILWAY_PUBLIC_DOMAIN on Railway).'
    );
  }

  return {
    isProduction,
    isRailway,
    trustMode,
    customMatchers,
    allowedHosts,
    allowedOrigins,
    enforceHttps
  };
}

export function isTrustedProxyIp(ip, proxyConfig) {
  const norm = normalizeIp(ip);
  if (!norm || !net.isIP(norm)) return false;
  if (proxyConfig.trustMode === 'none') return false;
  if (proxyConfig.trustMode === 'any') return true;
  if (proxyConfig.trustMode === 'loopback') return LOOPBACK_MATCHERS.some((fn) => fn(norm));
  if (proxyConfig.trustMode === 'private') return PRIVATE_MATCHERS.some((fn) => fn(norm));
  return proxyConfig.customMatchers.some((fn) => fn(norm));
}

export function isValidHostHeader(rawHost) {
  if (typeof rawHost !== 'string') return false;
  const host = rawHost.trim();
  if (!host || host.length > 255) return false;
  if (/[\s,@/\\]/.test(host)) return false;
  if (!HOST_REGEX.test(host)) return false;
  const portMatch = host.match(/:(\d+)$/);
  if (portMatch) {
    const port = Number(portMatch[1]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  }
  return true;
}

export function isLoopbackIp(ip) {
  const norm = normalizeIp(ip);
  return Boolean(norm && LOOPBACK_MATCHERS.some((fn) => fn(norm)));
}

export function resolveRequestContext(req, proxyConfig, { isHealthRoute = false } = {}) {
  const peerIp = normalizeIp(req.socket?.remoteAddress || '127.0.0.1') || '127.0.0.1';
  const proxyTrusted = isTrustedProxyIp(peerIp, proxyConfig);

  // Reject multiple Host headers or malformed Host
  const rawHostHeader = req.headers.host;
  if (Array.isArray(rawHostHeader)) {
    return { valid: false, status: 400, error: 'Duplicate Host headers rejected' };
  }
  const directHost = String(rawHostHeader || '').trim();
  if (directHost && !isValidHostHeader(directHost)) {
    return { valid: false, status: 400, error: 'Invalid Host header' };
  }

  let effectiveHost = directHost || 'localhost';
  let effectiveProto = req.socket?.encrypted ? 'https' : 'http';
  let clientIp = peerIp;
  let spoofedProxyAttempt = false;

  if (proxyTrusted) {
    const rawXfHost = req.headers['x-forwarded-host'];
    if (rawXfHost !== undefined) {
      if (Array.isArray(rawXfHost) || String(rawXfHost).includes(',')) {
        return { valid: false, status: 400, error: 'Ambiguous X-Forwarded-Host rejected' };
      }
      const xfHost = String(rawXfHost).trim();
      if (!isValidHostHeader(xfHost)) {
        return { valid: false, status: 400, error: 'Invalid X-Forwarded-Host header' };
      }
      effectiveHost = xfHost;
    }

    const rawXfProto = req.headers['x-forwarded-proto'];
    if (rawXfProto !== undefined) {
      if (Array.isArray(rawXfProto)) {
        return { valid: false, status: 400, error: 'Ambiguous X-Forwarded-Proto rejected' };
      }
      const parts = String(rawXfProto)
        .split(',')
        .map((p) => p.trim().toLowerCase())
        .filter(Boolean);
      const proto = parts[parts.length - 1];
      if (!proto || !['http', 'https'].includes(proto)) {
        return { valid: false, status: 400, error: 'Invalid X-Forwarded-Proto header' };
      }
      effectiveProto = proto;
    }

    const rawXff = req.headers['x-forwarded-for'];
    if (rawXff !== undefined) {
      const xffStr = Array.isArray(rawXff) ? rawXff.join(',') : String(rawXff);
      const hops = xffStr
        .split(',')
        .map((h) => normalizeIp(h))
        .filter(Boolean);
      if (hops.length > 16) {
        return { valid: false, status: 400, error: 'Excessive X-Forwarded-For hop chain' };
      }
      for (const hop of hops) {
        if (!net.isIP(hop)) {
          return { valid: false, status: 400, error: 'Malformed IP in X-Forwarded-For' };
        }
      }
      // Right-to-left traversal: find the rightmost hop not belonging to a trusted proxy
      let resolved = null;
      for (let i = hops.length - 1; i >= 0; i--) {
        if (!isTrustedProxyIp(hops[i], proxyConfig)) {
          resolved = hops[i];
          break;
        }
      }
      if (resolved) clientIp = resolved;
      else if (hops.length > 0) clientIp = hops[0];
    } else if (req.headers['x-real-ip']) {
      const realIp = normalizeIp(Array.isArray(req.headers['x-real-ip']) ? req.headers['x-real-ip'][0] : req.headers['x-real-ip']);
      if (!realIp || !net.isIP(realIp)) {
        return { valid: false, status: 400, error: 'Malformed X-Real-IP header' };
      }
      clientIp = realIp;
    }
  } else if (
    req.headers['x-forwarded-host'] ||
    req.headers['x-forwarded-proto'] ||
    req.headers['x-forwarded-for'] ||
    req.headers['x-real-ip']
  ) {
    spoofedProxyAttempt = true;
  }

  const hostOnly = effectiveHost.toLowerCase();
  const hostNoPort = hostOnly.replace(/:\d+$/, '');
  const hasForwardingHeaders = Boolean(
    req.headers['x-forwarded-host'] ||
      req.headers['x-forwarded-proto'] ||
      req.headers['x-forwarded-for'] ||
      req.headers['x-real-ip']
  );
  if (proxyConfig.allowedHosts.size > 0) {
    const railwayHealthProbe =
      isHealthRoute && proxyConfig.isRailway && proxyTrusted && hostNoPort === 'healthcheck.railway.app';
    const dockerLoopbackHealthProbe =
      isHealthRoute &&
      isLoopbackIp(peerIp) &&
      !hasForwardingHeaders &&
      (hostNoPort === '127.0.0.1' || hostNoPort === 'localhost' || hostNoPort === '::1' || hostNoPort === '[::1]');
    const allowed =
      railwayHealthProbe ||
      dockerLoopbackHealthProbe ||
      proxyConfig.allowedHosts.has(hostOnly) ||
      proxyConfig.allowedHosts.has(hostNoPort);
    if (!allowed) {
      return { valid: false, status: 403, error: 'Host not permitted', spoofedProxyAttempt };
    }
  }

  return {
    valid: true,
    peerIp,
    clientIp,
    proxyTrusted,
    spoofedProxyAttempt,
    effectiveHost,
    effectiveProto,
    isHttps: effectiveProto === 'https'
  };
}

export function verifyOriginAndFetchMetadata(req, ctx, proxyConfig) {
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (secFetchSite === 'cross-site' || secFetchSite === 'same-site') {
    return { ok: false, reason: 'Cross-site or cross-subdomain request blocked by Fetch Metadata policy' };
  }

  const originHeader = req.headers.origin;
  if (originHeader !== undefined) {
    if (Array.isArray(originHeader) || originHeader === 'null' || !String(originHeader).trim()) {
      return { ok: false, reason: 'Opaque or empty Origin rejected' };
    }
    let parsedOrigin;
    try {
      parsedOrigin = new URL(String(originHeader).trim());
    } catch {
      return { ok: false, reason: 'Malformed Origin header' };
    }
    if (!['http:', 'https:'].includes(parsedOrigin.protocol)) {
      return { ok: false, reason: 'Unsupported Origin protocol' };
    }
    const originLower = parsedOrigin.origin.toLowerCase();
    const originHostLower = parsedOrigin.host.toLowerCase();
    const expectedHostLower = ctx.effectiveHost.toLowerCase();

    if (proxyConfig.allowedOrigins.size > 0 && !proxyConfig.allowedOrigins.has(originLower)) {
      return { ok: false, reason: 'Origin not in configured ALLOWED_ORIGINS' };
    }
    if (originHostLower !== expectedHostLower) {
      return { ok: false, reason: 'Origin host mismatch' };
    }
    if (ctx.isHttps && parsedOrigin.protocol !== 'https:') {
      return { ok: false, reason: 'Non-HTTPS Origin rejected on HTTPS endpoint' };
    }
  } else if (req.headers.referer) {
    let parsedRef;
    try {
      parsedRef = new URL(String(req.headers.referer).trim());
    } catch {
      return { ok: false, reason: 'Malformed Referer header' };
    }
    if (parsedRef.host.toLowerCase() !== ctx.effectiveHost.toLowerCase()) {
      return { ok: false, reason: 'Cross-origin Referer rejected' };
    }
  }

  return { ok: true };
}
