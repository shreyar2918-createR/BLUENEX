const crypto = require('crypto');
const express = require('express');

/**
 * Sample upstream website backend illustrating how your website verifies that
 * every incoming request passed through the Dual-Boss Reverse-Proxy Firewall.
 */
function createSampleWebsiteApp(proxySecret) {
  const app = express();
  app.use(express.json());

  app.use((req, res, next) => {
    const verified = req.header('x-firewall-verified');
    const sessionId = req.header('x-firewall-session-id');
    const ts = req.header('x-firewall-timestamp');
    const sig = req.header('x-firewall-signature');

    if (verified !== 'true' || !sessionId || !ts || !sig) {
      return res.status(403).json({ error: 'Direct access bypassed firewall.' });
    }

    const expected = crypto
      .createHmac('sha256', proxySecret)
      .update(`${sessionId}:${ts}`)
      .digest('hex');

    if (sig !== expected) {
      return res.status(403).json({ error: 'Invalid firewall HMAC signature.' });
    }

    req.firewallSessionId = sessionId;
    return next();
  });

  app.get('/', (req, res) => {
    res.json({
      message: 'Welcome to your protected Website Backend!',
      firewallSessionId: req.firewallSessionId,
    });
  });

  app.post('/echo', (req, res) => {
    res.json({
      receivedByWebsite: req.body,
      firewallSessionId: req.firewallSessionId,
    });
  });

  return app;
}

if (require.main === module) {
  const { loadConfig } = require('../src/config');
  const config = loadConfig();
  const upstreamPort = Number(new URL(config.upstreamUrl).port || 4000);
  const app = createSampleWebsiteApp(config.firewall.proxySecret);
  app.listen(upstreamPort, () => {
    console.log(`Sample upstream website backend listening on http://localhost:${upstreamPort}`);
  });
}

module.exports = { createSampleWebsiteApp };
