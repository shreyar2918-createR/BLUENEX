const crypto = require('crypto');
const { timingSafeEqualStr, reconstructMasterKey } = require('./crypto');

class DualBossSessionStore {
  constructor(config, auditLogger) {
    this.config = config;
    this.audit = auditLogger;
    this.pendingBoss = null;
    this.sessions = new Map();
  }

  /**
   * Handles a synchronous Dual-Boss unlock attempt.
   * Holds the first boss's HTTP request for up to `syncWindowMs`.
   * When the second boss authenticates within the window, reconstructs the 256-bit
   * master key in RAM and issues a short-lived sessionToken.
   */
  handleUnlockRequest(req, res) {
    const apiKey = req.body?.apiKey || req.header('x-api-key');
    const encryptedCode = req.body?.encryptedCode;
    const ip = req.ip;

    if (!timingSafeEqualStr(apiKey || '', this.config.keys.dualBoss)) {
      this.audit.log('DUAL_BOSS_INVALID_API_KEY', { ip });
      return res.status(401).json({
        status: 'DENIED',
        message: 'Invalid API key.',
      });
    }

    let role = null;
    if (timingSafeEqualStr(encryptedCode || '', this.config.keys.boss1)) {
      role = 'boss1';
    } else if (timingSafeEqualStr(encryptedCode || '', this.config.keys.boss2)) {
      role = 'boss2';
    } else {
      this.audit.log('DUAL_BOSS_INVALID_CODE', { ip });
      return res.status(401).json({
        status: 'DENIED',
        message: 'Invalid encrypted code.',
      });
    }

    // Both bosses arrived within the sync window -> UNLOCK
    if (this.pendingBoss && this.pendingBoss.role !== role) {
      const firstBoss = this.pendingBoss;
      this.pendingBoss = null;
      clearTimeout(firstBoss.timer);

      const code1 = role === 'boss1' ? encryptedCode : firstBoss.encryptedCode;
      const code2 = role === 'boss2' ? encryptedCode : firstBoss.encryptedCode;

      let masterKey;
      try {
        masterKey = reconstructMasterKey(code1, code2);
      } catch (err) {
        this.audit.log('DUAL_BOSS_KEY_RECONSTRUCTION_FAILED', { error: err.message });
        const errPayload = { status: 'ERROR', message: 'Key reconstruction failed.' };
        if (!firstBoss.res.headersSent) firstBoss.res.status(500).json(errPayload);
        return res.status(500).json(errPayload);
      }

      const sessionToken = crypto.randomBytes(32).toString('hex');
      const sessionId = crypto.createHash('sha256').update(sessionToken).digest('hex').slice(0, 16);
      const createdAt = Date.now();
      const expiresAt = createdAt + this.config.sessionTtlMs;

      const ttlTimer = setTimeout(() => {
        this.destroySession(sessionToken, 'TTL_EXPIRED');
      }, this.config.sessionTtlMs);
      if (typeof ttlTimer.unref === 'function') ttlTimer.unref();

      this.sessions.set(sessionToken, {
        sessionId,
        masterKey,
        createdAt,
        expiresAt,
        ttlTimer,
        combinedBundles: new Map(),
      });

      this.audit.log('DUAL_BOSS_UNLOCKED', {
        sessionId,
        expiresAt: new Date(expiresAt).toISOString(),
        ip1: firstBoss.ip,
        ip2: ip,
      });

      const successResponse = {
        status: 'UNLOCKED',
        message: 'Both bosses verified simultaneously under the API key. Firewall session granted.',
        sessionToken,
        sessionId,
        expiresAt: new Date(expiresAt).toISOString(),
        ttlMs: this.config.sessionTtlMs,
      };

      if (!firstBoss.res.headersSent) {
        firstBoss.res.status(200).json(successResponse);
      }
      return res.status(200).json(successResponse);
    }

    // Prevent the same boss from unlocking alone
    if (this.pendingBoss && this.pendingBoss.role === role) {
      this.audit.log('DUAL_BOSS_DUPLICATE_ATTEMPT', { role, ip });
      return res.status(409).json({
        status: 'WAITING',
        message: 'Already waiting for the other boss to log in.',
      });
    }

    // Hold the first boss's request until the second arrives or window expires
    const timer = setTimeout(() => {
      if (this.pendingBoss && this.pendingBoss.timer === timer) {
        const timedOut = this.pendingBoss;
        this.pendingBoss = null;
        this.audit.log('DUAL_BOSS_SYNC_TIMEOUT', { role: timedOut.role, ip: timedOut.ip });
        if (!timedOut.res.headersSent) {
          timedOut.res.status(408).json({
            status: 'LOCKED',
            message: `Access denied. The second boss did not log in within ${this.config.syncWindowMs}ms.`,
          });
        }
      }
    }, this.config.syncWindowMs);

    this.audit.log('DUAL_BOSS_FIRST_ARRIVED', { role, ip });
    this.pendingBoss = { role, encryptedCode, res, timer, ip };

    req.on('close', () => {
      if (!res.writableEnded && this.pendingBoss && this.pendingBoss.timer === timer) {
        clearTimeout(timer);
        this.pendingBoss = null;
        this.audit.log('DUAL_BOSS_FIRST_DISCONNECTED', { role, ip });
      }
    });
  }

  getSession(sessionToken) {
    if (!sessionToken || typeof sessionToken !== 'string') return null;
    const session = this.sessions.get(sessionToken);
    if (!session) return null;
    if (Date.now() >= session.expiresAt) {
      this.destroySession(sessionToken, 'TTL_EXPIRED');
      return null;
    }
    return session;
  }

  destroySession(sessionToken, reason = 'MANUAL_LOGOUT') {
    const session = this.sessions.get(sessionToken);
    if (!session) return false;

    clearTimeout(session.ttlTimer);
    if (Buffer.isBuffer(session.masterKey)) {
      session.masterKey.fill(0);
    }
    session.combinedBundles.clear();
    this.sessions.delete(sessionToken);
    this.audit.log('DUAL_BOSS_SESSION_DESTROYED', { sessionId: session.sessionId, reason });
    return true;
  }

  destroyAll() {
    if (this.pendingBoss) {
      clearTimeout(this.pendingBoss.timer);
      if (!this.pendingBoss.res.headersSent) {
        this.pendingBoss.res.status(503).json({ status: 'LOCKED', message: 'Firewall shutting down.' });
      }
      this.pendingBoss = null;
    }
    for (const token of Array.from(this.sessions.keys())) {
      this.destroySession(token, 'SERVER_SHUTDOWN');
    }
  }
}

module.exports = { DualBossSessionStore };
