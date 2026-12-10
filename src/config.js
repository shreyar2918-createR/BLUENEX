const path = require('path');
const dotenv = require('dotenv');

function loadConfig(envOverrides = {}) {
  dotenv.config({ quiet: true });

  const env = { ...process.env, ...envOverrides };

  const requiredVars = [
    'DUAL_BOSS_API_KEY',
    'BOSS_1_CODE',
    'BOSS_2_CODE',
    'SPLIT_STORE_API_KEY',
    'COMBINE_API_KEY',
    'VERIFY_API_KEY',
  ];

  for (const key of requiredVars) {
    if (!env[key] || env[key].includes('REPLACE')) {
      throw new Error(`Missing or unconfigured required environment variable: ${key}`);
    }
  }

  const storageNodes = (env.STORAGE_NODES || 'http://localhost:4001,http://localhost:4002,http://localhost:4003,http://localhost:4004')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  if (storageNodes.length < 2) {
    throw new Error('STORAGE_NODES must specify at least 2 isolated server URLs.');
  }

  const allowedIps = (env.ALLOWED_IPS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const corsOrigins = (env.CORS_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    port: Number(env.PORT || 3000),
    upstreamUrl: env.UPSTREAM_URL || 'http://localhost:4000',
    syncWindowMs: Number(env.SYNC_WINDOW_MS || 5000),
    sessionTtlMs: Number(env.SESSION_TTL_MS || 300000),
    keys: {
      dualBoss: env.DUAL_BOSS_API_KEY,
      boss1: env.BOSS_1_CODE,
      boss2: env.BOSS_2_CODE,
      splitStore: env.SPLIT_STORE_API_KEY,
      combine: env.COMBINE_API_KEY,
      verify: env.VERIFY_API_KEY,
    },
    storage: {
      embedLocal: env.EMBED_LOCAL_STORAGE !== 'false',
      nodes: storageNodes,
      sharedSecret: env.STORAGE_SHARED_SECRET || 'dev-cluster-secret-change-me',
      baseDir: env.STORAGE_DIR || path.resolve(process.cwd(), 'storage'),
      decoyCount: Math.max(1, Number(env.DECOY_COUNT || 2)),
    },
    firewall: {
      allowedIps,
      corsOrigins,
      proxySecret: env.FIREWALL_PROXY_SECRET || 'dev-proxy-secret-change-me',
      rateLimitWindowMs: Number(env.RATE_LIMIT_WINDOW_MS || 60000),
      rateLimitMax: Number(env.RATE_LIMIT_MAX || 120),
      authRateLimitMax: Number(env.AUTH_RATE_LIMIT_MAX || 20),
      auditLogPath: env.AUDIT_LOG_PATH || path.resolve(process.cwd(), 'logs', 'audit.log'),
      silentAuditConsole: env.SILENT_AUDIT_CONSOLE === 'true',
    },
  };
}

module.exports = { loadConfig };
