const fs = require('fs');
const path = require('path');
const express = require('express');
const { timingSafeEqualStr } = require('../security/crypto');

function safeId(raw) {
  return String(raw || '').replace(/[^a-zA-Z0-9_-]/g, '');
}

function createStorageNodeApp({ serverId, dataDir, sharedSecret }) {
  fs.mkdirSync(dataDir, { recursive: true });
  const app = express();
  app.use(express.json({ limit: '15mb' }));

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', serverId });
  });

  // All shard operations require internal cluster shared secret
  app.use((req, res, next) => {
    const provided = req.header('x-storage-secret') || '';
    if (!timingSafeEqualStr(provided, sharedSecret)) {
      return res.status(401).json({ error: 'Unauthorized storage node access' });
    }
    return next();
  });

  app.put('/shards/:shardId', (req, res) => {
    const shardId = safeId(req.params.shardId);
    const paperId = safeId(req.body?.paperId);
    if (!shardId || !paperId || !req.body?.encryptedRecord) {
      return res.status(400).json({ error: 'Missing shardId, paperId, or encryptedRecord' });
    }

    const record = {
      shardId,
      paperId,
      serverId,
      storedAt: new Date().toISOString(),
      encryptedRecord: req.body.encryptedRecord,
    };

    const filePath = path.join(dataDir, `${paperId}__${shardId}.json`);
    fs.writeFileSync(filePath, JSON.stringify(record), 'utf8');
    return res.status(201).json({ status: 'STORED', serverId, shardId, paperId });
  });

  app.get('/shards', (req, res) => {
    const paperId = safeId(req.query.paperId);
    const files = fs.readdirSync(dataDir).filter((f) => f.endsWith('.json'));
    const matching = [];

    for (const file of files) {
      if (paperId && !file.startsWith(`${paperId}__`)) continue;
      const content = JSON.parse(fs.readFileSync(path.join(dataDir, file), 'utf8'));
      matching.push(content);
    }

    return res.json({ serverId, shards: matching });
  });

  app.delete('/shards/paper/:paperId', (req, res) => {
    const paperId = safeId(req.params.paperId);
    if (!paperId) return res.status(400).json({ error: 'Invalid paperId' });

    const files = fs.readdirSync(dataDir).filter((f) => f.startsWith(`${paperId}__`) && f.endsWith('.json'));
    for (const file of files) {
      fs.unlinkSync(path.join(dataDir, file));
    }
    return res.json({ serverId, deletedCount: files.length });
  });

  return app;
}

function startStorageNode({ serverId, port, dataDir, sharedSecret }) {
  const app = createStorageNodeApp({ serverId, dataDir, sharedSecret });
  return new Promise((resolve, reject) => {
    const server = app.listen(port, () => {
      resolve({
        serverId,
        port,
        url: `http://localhost:${port}`,
        close: () => new Promise((resClose) => server.close(resClose)),
      });
    });
    server.on('error', reject);
  });
}

module.exports = { createStorageNodeApp, startStorageNode };
