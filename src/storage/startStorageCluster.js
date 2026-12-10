const path = require('path');
const { startStorageNode } = require('./storageServer');

async function startLocalStorageCluster(config) {
  const handles = [];
  for (let i = 0; i < config.storage.nodes.length; i++) {
    const nodeUrl = new URL(config.storage.nodes[i]);
    const port = Number(nodeUrl.port) || 4001 + i;
    const serverId = `server_${i + 1}`;
    const dataDir = path.join(config.storage.baseDir, serverId);
    const handle = await startStorageNode({
      serverId,
      port,
      dataDir,
      sharedSecret: config.storage.sharedSecret,
    });
    handles.push(handle);
  }
  return handles;
}

if (require.main === module) {
  const { loadConfig } = require('../config');
  const config = loadConfig();
  startLocalStorageCluster(config)
    .then((handles) => {
      console.log('Isolated storage cluster started:');
      for (const h of handles) {
        console.log(`  - ${h.serverId} -> ${h.url}`);
      }
    })
    .catch((err) => {
      console.error('Failed to start storage cluster:', err);
      process.exit(1);
    });
}

module.exports = { startLocalStorageCluster };
