const express = require('express');
const { AuditLogger } = require('./security/auditLog');
const { DualBossSessionStore } = require('./security/sessionStore');
const { createFirewallMiddleware } = require('./middleware/firewall');
const { HttpStorageAdapter } = require('./storage/storageAdapter');
const { createAuthRouter } = require('./routes/authRoutes');
const { createPaperRouter } = require('./routes/paperRoutes');
const { createReverseProxyHandler } = require('./middleware/reverseProxy');

function createFirewallApp(config) {
  const app = express();
  app.disable('x-powered-by');

  const auditLogger = new AuditLogger({
    logPath: config.firewall.auditLogPath,
    silentConsole: config.firewall.silentAuditConsole,
  });

  const sessionStore = new DualBossSessionStore(config, auditLogger);
  const firewall = createFirewallMiddleware(config, sessionStore, auditLogger);
  const storageAdapter = new HttpStorageAdapter({
    nodes: config.storage.nodes,
    sharedSecret: config.storage.sharedSecret,
  });

  // 1. Global Perimeter Firewall Controls
  app.use(firewall.securityHeaders);
  app.use(firewall.corsMiddleware);
  app.use(firewall.ipAllowlist);
  app.use(firewall.generalLimiter);

  // 2. Public Health Endpoint (does not expose secrets or upstream backend)
  app.get('/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'dual-boss-paper-firewall',
      storageNodesConfigured: config.storage.nodes.length,
    });
  });

  // 3. Firewall's Own Routes (JSON parser scoped ONLY here so proxied POST streams stay intact)
  const jsonParser = express.json({ limit: '25mb' });
  app.use('/api/boss-unlock', jsonParser);
  app.use('/api/boss-status', jsonParser);
  app.use('/api/boss-logout', jsonParser);
  app.use('/api/paper', jsonParser);

  app.use(createAuthRouter(sessionStore, firewall));
  app.use(createPaperRouter(config, firewall, storageAdapter, auditLogger));

  // 4. Block-All-By-Default Reverse Proxy to Upstream Website Backend
  const proxyHandler = createReverseProxyHandler(config, auditLogger);
  app.use('/', firewall.requireDualBossSession, proxyHandler);

  // Global Error Handler
  app.use((err, req, res, _next) => {
    auditLogger.log('FIREWALL_UNHANDLED_ERROR', { path: req.originalUrl, error: err.message });
    if (!res.headersSent) {
      res.status(err.status || 500).json({
        status: 'ERROR',
        message: err.message || 'Internal firewall error',
      });
    }
  });

  return { app, sessionStore, auditLogger, storageAdapter };
}

module.exports = { createFirewallApp };
