const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { timingSafeEqualStr } = require('../security/crypto');

function extractSessionToken(req) {
  const auth = req.header('authorization');
  if (auth && auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim();
  }
  return req.header('x-session-token') || null;
}

function normalizeIp(ip) {
  if (!ip) return '';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

function createFirewallMiddleware(config, sessionStore, auditLogger) {
  const securityHeaders = helmet({
    contentSecurityPolicy: false, // Allows proxying upstream website HTML/scripts cleanly
    crossOriginResourcePolicy: { policy: 'same-site' },
  });

  const corsMiddleware = cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (config.firewall.corsOrigins.length === 0) {
        return callback(new Error('CORS disabled for browser origins'), false);
      }
      if (config.firewall.corsOrigins.includes(origin)) {
        return callback(null, true);
      }
      auditLogger.log('FIREWALL_CORS_BLOCKED', { origin });
      return callback(new Error('Origin not allowed by firewall CORS policy'), false);
    },
    credentials: true,
  });

  const generalLimiter = rateLimit({
    windowMs: config.firewall.rateLimitWindowMs,
    max: config.firewall.rateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      auditLogger.log('FIREWALL_RATE_LIMIT_EXCEEDED', { ip: req.ip, path: req.originalUrl });
      res.status(429).json({
        status: 'BLOCKED',
        message: 'Too many requests blocked by firewall rate limiter.',
      });
    },
  });

  const authLimiter = rateLimit({
    windowMs: config.firewall.rateLimitWindowMs,
    max: config.firewall.authRateLimitMax,
    standardHeaders: true,
    legacyHeaders: false,
    handler: (req, res) => {
      auditLogger.log('FIREWALL_AUTH_RATE_LIMIT_EXCEEDED', { ip: req.ip, path: req.originalUrl });
      res.status(429).json({
        status: 'BLOCKED',
        message: 'Too many authentication attempts blocked by firewall.',
      });
    },
  });

  function ipAllowlist(req, res, next) {
    if (config.firewall.allowedIps.length === 0) {
      return next();
    }
    const clientIp = normalizeIp(req.ip);
    const allowed = config.firewall.allowedIps.map(normalizeIp);
    if (!allowed.includes(clientIp)) {
      auditLogger.log('FIREWALL_IP_BLOCKED', { ip: clientIp, path: req.originalUrl });
      return res.status(403).json({
        status: 'BLOCKED',
        message: 'Client IP is not on the firewall allowlist.',
      });
    }
    return next();
  }

  function requireDualBossSession(req, res, next) {
    const token = extractSessionToken(req);
    const session = sessionStore.getSession(token);
    if (!session) {
      auditLogger.log('FIREWALL_SESSION_REJECTED', {
        ip: req.ip,
        method: req.method,
        path: req.originalUrl,
      });
      return res.status(401).json({
        status: 'LOCKED',
        message: 'Firewall blocked request: active Dual-Boss sessionToken is required.',
      });
    }
    req.bossSession = session;
    req.bossSessionToken = token;
    return next();
  }

  function requireStageApiKey(expectedKey, keyName, headerNames = ['x-api-key']) {
    return (req, res, next) => {
      let provided = null;
      for (const h of headerNames) {
        const val = req.header(h);
        if (val) {
          provided = val;
          break;
        }
      }
      if (!provided && req.body && typeof req.body.apiKey === 'string') {
        provided = req.body.apiKey;
      }

      if (!timingSafeEqualStr(provided || '', expectedKey)) {
        auditLogger.log('FIREWALL_STAGE_KEY_REJECTED', {
          keyName,
          sessionId: req.bossSession?.sessionId,
          ip: req.ip,
          path: req.originalUrl,
        });
        return res.status(403).json({
          status: 'DENIED',
          message: `Invalid or missing ${keyName} API key.`,
        });
      }
      return next();
    };
  }

  return {
    securityHeaders,
    corsMiddleware,
    generalLimiter,
    authLimiter,
    ipAllowlist,
    requireDualBossSession,
    requireStageApiKey,
    extractSessionToken,
  };
}

module.exports = { createFirewallMiddleware, extractSessionToken };
