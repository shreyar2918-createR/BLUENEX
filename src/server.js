const { loadConfig } = require('./config');
const { createFirewallApp } = require('./app');
const { startLocalStorageCluster } = require('./storage/startStorageCluster');

async function main() {
  const config = loadConfig();

  let storageHandles = [];
  if (config.storage.embedLocal) {
    storageHandles = await startLocalStorageCluster(config);
    console.log(`Started ${storageHandles.length} isolated local storage servers:`);
    for (const h of storageHandles) {
      console.log(`  - ${h.serverId}: ${h.url}`);
    }
  }

  const { app, sessionStore } = createFirewallApp(config);

  const server = app.listen(config.port, () => {
    console.log(`Dual-Boss Protected Firewall listening on http://localhost:${config.port}`);
    console.log(`Reverse-proxy target upstream website: ${config.upstreamUrl}`);
    console.log('SECURITY NOTICE: Rotate all keys in .env before deploying to production.');
  });

  async function shutdown(signal) {
    console.log(`\nReceived ${signal}. Wiping RAM keys and shutting down...`);
    sessionStore.destroyAll();
    await new Promise((resolve) => server.close(resolve));
    await Promise.all(storageHandles.map((h) => h.close()));
    process.exit(0);
  }

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
