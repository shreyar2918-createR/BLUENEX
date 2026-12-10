const express = require('express');

function createAuthRouter(sessionStore, firewall) {
  const router = express.Router();

  router.post('/api/boss-unlock', firewall.authLimiter, (req, res) => {
    sessionStore.handleUnlockRequest(req, res);
  });

  router.get('/api/boss-status', firewall.requireDualBossSession, (req, res) => {
    const remainingMs = Math.max(0, req.bossSession.expiresAt - Date.now());
    res.json({
      status: 'UNLOCKED',
      sessionId: req.bossSession.sessionId,
      expiresAt: new Date(req.bossSession.expiresAt).toISOString(),
      remainingMs,
    });
  });

  router.post('/api/boss-logout', firewall.requireDualBossSession, (req, res) => {
    sessionStore.destroySession(req.bossSessionToken, 'MANUAL_LOGOUT');
    res.json({
      status: 'LOCKED',
      message: 'Session closed and 256-bit master key wiped from memory.',
    });
  });

  return router;
}

module.exports = { createAuthRouter };
