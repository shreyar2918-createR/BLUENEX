const fs = require('fs');
const path = require('path');

class AuditLogger {
  constructor({ logPath, silentConsole = false }) {
    this.logPath = logPath;
    this.silentConsole = silentConsole;
    fs.mkdirSync(path.dirname(logPath), { recursive: true });
  }

  log(event, details = {}) {
    const entry = {
      timestamp: new Date().toISOString(),
      event,
      ...details,
    };
    const line = JSON.stringify(entry);
    try {
      fs.appendFileSync(this.logPath, line + '\n', 'utf8');
    } catch {
      // Avoid crashing request path if log disk write fails
    }
    if (!this.silentConsole) {
      console.log(`[AUDIT] ${line}`);
    }
    return entry;
  }
}

module.exports = { AuditLogger };
