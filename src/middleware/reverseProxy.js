const { createProxyMiddleware } = require('http-proxy-middleware');
const { signProxyHeader } = require('../security/crypto');

function createReverseProxyHandler(config, auditLogger) {
  return createProxyMiddleware({
    target: config.upstreamUrl,
    changeOrigin: true,
    xfwd: true,
    on: {
      proxyReq(proxyReq, req) {
        const ts = String(Date.now());
        const sessionId = req.bossSession?.sessionId || 'unknown';
        const sig = signProxyHeader(sessionId, ts, config.firewall.proxySecret);

        // Strip sensitive session token before forwarding to upstream website backend
        proxyReq.removeHeader('x-session-token');
        proxyReq.setHeader('x-firewall-verified', 'true');
        proxyReq.setHeader('x-firewall-session-id', sessionId);
        proxyReq.setHeader('x-firewall-timestamp', ts);
        proxyReq.setHeader('x-firewall-signature', sig);
      },
      error(err, req, res) {
        auditLogger.log('FIREWALL_UPSTREAM_PROXY_ERROR', {
          path: req.originalUrl,
          error: err.message,
        });
        if (!res.headersSent) {
          res.status(502).json({
            status: 'BAD_GATEWAY',
            message: 'Upstream website backend is unreachable.',
          });
        }
      },
    },
  });
}

module.exports = { createReverseProxyHandler };
