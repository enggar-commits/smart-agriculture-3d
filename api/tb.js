// ============================================================================
// Vercel Serverless Proxy — ThingsBoard Cloud Auto-Login + PIN Admin Guard
// Lokasi file di repository GitHub / Vercel: api/tb.js
//
// Environment Variables di Vercel (Settings -> Environment Variables):
//   TB_SERVER_URL     = https://eu.thingsboard.cloud
//   TB_USERNAME       = email_akun_thingsboard_anda@domain.com
//   TB_PASSWORD       = password_akun_thingsboard_anda
//   TB_ESP_DEVICE_ID  = 63208bb0-ca14-11f1-b7e2-11f1cb81fc8d
//   TB_RPI_DEVICE_ID  = (opsional, kosongkan jika YOLO lewat ESP32)
//   ADMIN_PIN         = 123456 (ganti dengan PIN rahasia admin Anda)
// ============================================================================

const crypto = require('crypto');

// Cache JWT di memori instance serverless (otomatis refresh / re-login saat expired)
let cachedToken = null;
let cachedRefreshToken = null;
let tokenAcquiredAt = 0;
let activeAuthPromise = null;

const TOKEN_PROACTIVE_REFRESH_MS = 45 * 60 * 1000; // Refresh proaktif tiap 45 menit

const ALLOWED_SHARED_KEYS = new Set([
  'control_mode',
  'pump_air_cmd',
  'pump_nutrisi_cmd',
  'pump_fungisida_cmd',
  'pump_insektisida_cmd',
  'yolo_cmd_id',
  'yolo_class',
  'yolo_confidence',
  'yolo_count',
  'yolo_fung_ms',
  'yolo_insek_ms'
]);

function getEnvConfig() {
  const serverUrl = (process.env.TB_SERVER_URL || 'https://eu.thingsboard.cloud')
    .trim()
    .replace(/\/+$/, '');
  const username = (process.env.TB_USERNAME || '').trim();
  const password = process.env.TB_PASSWORD || '';
  const espDeviceId = (process.env.TB_ESP_DEVICE_ID || '').trim();
  const rpiDeviceId = (process.env.TB_RPI_DEVICE_ID || '').trim();
  const adminPin = (process.env.ADMIN_PIN || '').trim();

  const missingEnv = [];
  if (!username) missingEnv.push('TB_USERNAME');
  if (!password) missingEnv.push('TB_PASSWORD');
  if (!espDeviceId) missingEnv.push('TB_ESP_DEVICE_ID');

  return {
    serverUrl,
    username,
    password,
    espDeviceId,
    rpiDeviceId,
    adminPin,
    missingEnv,
    configured: missingEnv.length === 0
  };
}

function safeComparePin(inputPin, expectedPin) {
  if (!inputPin || !expectedPin) return false;
  const hashA = crypto.createHash('sha256').update(String(inputPin).trim()).digest();
  const hashB = crypto.createHash('sha256').update(String(expectedPin).trim()).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function maskDeviceId(uuid) {
  if (!uuid || uuid.length < 12) return uuid || '';
  return `${uuid.slice(0, 8)}...${uuid.slice(-6)}`;
}

async function loginWithCredentials(cfg) {
  const res = await fetch(`${cfg.serverUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      username: cfg.username,
      password: cfg.password
    })
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => '');
    throw new Error(
      `Login ThingsBoard gagal (HTTP ${res.status}). Pastikan TB_USERNAME & TB_PASSWORD benar (bukan akun SSO tanpa password). ${errText.slice(0, 120)}`
    );
  }

  const data = await res.json();
  if (!data || !data.token) {
    throw new Error('Respons login ThingsBoard tidak berisi token JWT.');
  }

  cachedToken = data.token;
  cachedRefreshToken = data.refreshToken || null;
  tokenAcquiredAt = Date.now();
  return cachedToken;
}

async function tryRefreshToken(cfg) {
  if (!cachedRefreshToken) return null;
  try {
    const res = await fetch(`${cfg.serverUrl}/api/auth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: cachedRefreshToken })
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data || !data.token) return null;
    cachedToken = data.token;
    if (data.refreshToken) cachedRefreshToken = data.refreshToken;
    tokenAcquiredAt = Date.now();
    return cachedToken;
  } catch (e) {
    return null;
  }
}

async function ensureServerToken(cfg, forceFresh = false) {
  const isStale = !cachedToken || (Date.now() - tokenAcquiredAt > TOKEN_PROACTIVE_REFRESH_MS);
  if (!forceFresh && !isStale) {
    return cachedToken;
  }

  if (!activeAuthPromise) {
    activeAuthPromise = (async () => {
      try {
        if (!forceFresh && cachedRefreshToken) {
          const refreshed = await tryRefreshToken(cfg);
          if (refreshed) return refreshed;
        }
        return await loginWithCredentials(cfg);
      } finally {
        activeAuthPromise = null;
      }
    })();
  }

  return activeAuthPromise;
}

async function tbAuthorizedFetch(cfg, path, options = {}, allowRetry = true) {
  const token = await ensureServerToken(cfg, false);
  const headers = Object.assign({}, options.headers || {}, {
    'X-Authorization': `Bearer ${token}`
  });

  const res = await fetch(`${cfg.serverUrl}${path}`, Object.assign({}, options, { headers }));

  // Jika token kedaluwarsa (HTTP 401), login ulang otomatis sekali dan ulangi request
  if (res.status === 401 && allowRetry) {
    cachedToken = null;
    const freshToken = await ensureServerToken(cfg, true);
    const retryHeaders = Object.assign({}, options.headers || {}, {
      'X-Authorization': `Bearer ${freshToken}`
    });
    return fetch(`${cfg.serverUrl}${path}`, Object.assign({}, options, { headers: retryHeaders }));
  }

  return res;
}

function parseRequestBody(req) {
  if (!req.body) return {};
  if (typeof req.body === 'object') return req.body;
  try {
    return JSON.parse(req.body);
  } catch (e) {
    return {};
  }
}

function sanitizeSharedAttributes(rawAttrs) {
  const clean = {};
  if (!rawAttrs || typeof rawAttrs !== 'object') return clean;

  for (const [k, v] of Object.entries(rawAttrs)) {
    if (!ALLOWED_SHARED_KEYS.has(k)) continue;
    if (k === 'control_mode') {
      if (v === 'AUTO' || v === 'MANUAL') clean[k] = v;
    } else if (k.endsWith('_cmd')) {
      clean[k] = Boolean(v);
    } else if (k === 'yolo_class') {
      clean[k] = String(v).slice(0, 64);
    } else if (k === 'yolo_fung_ms' || k === 'yolo_insek_ms') {
      const n = Math.round(Number(v) || 0);
      clean[k] = Math.max(0, Math.min(15000, n));
    } else if (k === 'yolo_cmd_id' || k === 'yolo_confidence' || k === 'yolo_count') {
      const n = Number(v);
      if (Number.isFinite(n)) clean[k] = n;
    }
  }
  return clean;
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Admin-Pin');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const cfg = getEnvConfig();
  const action = (req.query && req.query.action) ? String(req.query.action) : '';

  // --------------------------------------------------------------------------
  // GET /api/tb — Terbuka untuk seluruh user (Read-Only Monitoring Real-Time)
  // --------------------------------------------------------------------------
  if (req.method === 'GET') {
    if (action === 'status') {
      return res.status(200).json({
        ok: true,
        mode: 'proxy',
        configured: cfg.configured,
        missingEnv: cfg.missingEnv,
        serverUrl: cfg.serverUrl,
        espDeviceIdMasked: maskDeviceId(cfg.espDeviceId),
        hasRpiDevice: Boolean(cfg.rpiDeviceId),
        adminPinConfigured: Boolean(cfg.adminPin)
      });
    }

    if (!cfg.configured) {
      return res.status(503).json({
        ok: false,
        error: `Environment Variables Vercel belum lengkap: ${cfg.missingEnv.join(', ')}`,
        missingEnv: cfg.missingEnv
      });
    }

    try {
      const basePath = `/api/plugins/telemetry/DEVICE/${cfg.espDeviceId}`;
      const [keysRes, serverAttrRes, sharedAttrRes] = await Promise.all([
        tbAuthorizedFetch(cfg, `${basePath}/keys/timeseries`),
        tbAuthorizedFetch(cfg, `${basePath}/values/attributes/SERVER_SCOPE?keys=active,lastActivityTime`),
        tbAuthorizedFetch(cfg, `${basePath}/values/attributes/SHARED_SCOPE`)
      ]);

      if (!keysRes.ok) {
        return res.status(keysRes.status).json({
          ok: false,
          error: `Gagal membaca keys/timeseries perangkat (HTTP ${keysRes.status})`
        });
      }

      const detectedKeys = await keysRes.json();
      const serverAttributes = serverAttrRes.ok ? await serverAttrRes.json().catch(() => []) : [];
      const sharedAttributes = sharedAttrRes.ok ? await sharedAttrRes.json().catch(() => []) : [];

      let telemetry = {};
      if (Array.isArray(detectedKeys) && detectedKeys.length > 0) {
        const valuesRes = await tbAuthorizedFetch(
          cfg,
          `${basePath}/values/timeseries?keys=${encodeURIComponent(detectedKeys.join(','))}&limit=24`
        );
        if (!valuesRes.ok) {
          return res.status(valuesRes.status).json({
            ok: false,
            error: `Gagal membaca values/timeseries perangkat (HTTP ${valuesRes.status})`
          });
        }
        telemetry = await valuesRes.json().catch(() => ({}));
      }

      let visionTelemetry = null;
      if (cfg.rpiDeviceId) {
        const visionPath = `/api/plugins/telemetry/DEVICE/${cfg.rpiDeviceId}/values/timeseries?keys=yolo_class,yolo_confidence,yolo_count,disease_class,confidence,object_count&limit=1`;
        const visionRes = await tbAuthorizedFetch(cfg, visionPath);
        if (visionRes.ok) {
          visionTelemetry = await visionRes.json().catch(() => null);
        }
      }

      return res.status(200).json({
        ok: true,
        serverUrl: cfg.serverUrl,
        espDeviceIdMasked: maskDeviceId(cfg.espDeviceId),
        adminPinRequired: true,
        adminPinConfigured: Boolean(cfg.adminPin),
        serverAttributes: Array.isArray(serverAttributes) ? serverAttributes : [],
        sharedAttributes: Array.isArray(sharedAttributes) ? sharedAttributes : [],
        telemetry,
        visionTelemetry,
        serverTimeMs: Date.now()
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error: err.message || 'Gagal menghubungi ThingsBoard Cloud dari server proxy.'
      });
    }
  }

  // --------------------------------------------------------------------------
  // POST /api/tb — Diproteksi PIN Admin (Verifikasi PIN & Kontrol ESP32)
  // --------------------------------------------------------------------------
  if (req.method === 'POST') {
    const body = parseRequestBody(req);
    const postAction = body.action || action || 'push_shared';
    const providedPin = req.headers['x-admin-pin'] || body.pin || '';

    if (!cfg.adminPin) {
      return res.status(503).json({
        ok: false,
        error: 'ADMIN_PIN belum diatur di Vercel Environment Variables.'
      });
    }

    if (!safeComparePin(providedPin, cfg.adminPin)) {
      return res.status(403).json({
        ok: false,
        authorized: false,
        error: 'PIN Admin salah atau belum dimasukkan.'
      });
    }

    if (postAction === 'verify_pin') {
      return res.status(200).json({
        ok: true,
        authorized: true,
        message: 'Mode Admin berhasil dibuka.'
      });
    }

    if (!cfg.configured) {
      return res.status(503).json({
        ok: false,
        error: `Environment Variables Vercel belum lengkap: ${cfg.missingEnv.join(', ')}`
      });
    }

    const rawAttrs = (body.attributes && typeof body.attributes === 'object') ? body.attributes : body;
    const sanitized = sanitizeSharedAttributes(rawAttrs);

    if (Object.keys(sanitized).length === 0) {
      return res.status(400).json({
        ok: false,
        error: 'Payload atribut kendali kosong atau tidak diizinkan.'
      });
    }

    try {
      const pushPath = `/api/plugins/telemetry/DEVICE/${cfg.espDeviceId}/attributes/SHARED_SCOPE`;
      const pushRes = await tbAuthorizedFetch(cfg, pushPath, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sanitized)
      });

      if (!pushRes.ok) {
        const detail = await pushRes.text().catch(() => '');
        return res.status(pushRes.status).json({
          ok: false,
          error: `ThingsBoard menolak perintah (HTTP ${pushRes.status}). ${detail.slice(0, 120)}`
        });
      }

      return res.status(200).json({
        ok: true,
        pushed: sanitized
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error: err.message || 'Gagal mengirim perintah ke ThingsBoard Cloud.'
      });
    }
  }

  return res.status(405).json({ ok: false, error: 'Method tidak didukung.' });
};
