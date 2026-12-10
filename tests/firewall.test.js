const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { PDFDocument, StandardFonts } = require('pdf-lib');

const { loadConfig } = require('../src/config');
const { createFirewallApp } = require('../src/app');
const { startStorageNode } = require('../src/storage/storageServer');
const { createSampleWebsiteApp } = require('../examples/sample-website-backend');

function listenRandom(app) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(r)),
      });
    });
    server.on('error', reject);
  });
}

async function createSamplePdfBuffer(pageCount = 3) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  for (let i = 1; i <= pageCount; i++) {
    const page = doc.addPage([595, 842]);
    page.drawText(`Confidential Exam Question Paper - Page ${i}`, {
      x: 50,
      y: 780,
      size: 16,
      font,
    });
    page.drawText(`Question ${i}.1: Explain cryptographic dual-control.`, {
      x: 50,
      y: 740,
      size: 12,
      font,
    });
  }
  return Buffer.from(await doc.save());
}

describe('Dual-Boss Protected Paper Firewall End-to-End', () => {
  let tmpDir;
  let storageHandles = [];
  let upstreamHandle;
  let firewallHandle;
  let sessionStoreRef;
  let config;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dual-boss-fw-'));

    const storageSecret = 'test_cluster_secret_123456';
    const proxySecret = 'test_proxy_secret_123456';

    // 1. Start 4 isolated storage servers on ephemeral ports
    for (let i = 1; i <= 4; i++) {
      const app = require('../src/storage/storageServer').createStorageNodeApp({
        serverId: `server_${i}`,
        dataDir: path.join(tmpDir, `server_${i}`),
        sharedSecret: storageSecret,
      });
      const h = await listenRandom(app);
      storageHandles.push({ ...h, serverId: `server_${i}` });
    }

    // 2. Start sample upstream website backend
    upstreamHandle = await listenRandom(createSampleWebsiteApp(proxySecret));

    // 3. Load config pointing to ephemeral upstream + 4 ephemeral storage nodes
    config = loadConfig({
      PORT: '0',
      UPSTREAM_URL: upstreamHandle.url,
      SYNC_WINDOW_MS: '400',
      SESSION_TTL_MS: '60000',
      EMBED_LOCAL_STORAGE: 'false',
      STORAGE_NODES: storageHandles.map((h) => h.url).join(','),
      STORAGE_SHARED_SECRET: storageSecret,
      STORAGE_DIR: tmpDir,
      DECOY_COUNT: '2',
      FIREWALL_PROXY_SECRET: proxySecret,
      AUDIT_LOG_PATH: path.join(tmpDir, 'audit.log'),
      SILENT_AUDIT_CONSOLE: 'true',
      RATE_LIMIT_MAX: '1000',
      AUTH_RATE_LIMIT_MAX: '1000',
    });

    const { app, sessionStore } = createFirewallApp(config);
    sessionStoreRef = sessionStore;
    firewallHandle = await listenRandom(app);
  });

  after(async () => {
    if (sessionStoreRef) sessionStoreRef.destroyAll();
    if (firewallHandle) await firewallHandle.close();
    if (upstreamHandle) await upstreamHandle.close();
    await Promise.all(storageHandles.map((h) => h.close()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function unlockBothBosses() {
    const [res1, res2] = await Promise.all([
      fetch(`${firewallHandle.url}/api/boss-unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          apiKey: config.keys.dualBoss,
          encryptedCode: config.keys.boss1,
        }),
      }),
      new Promise((resolve) => setTimeout(resolve, 40)).then(() =>
        fetch(`${firewallHandle.url}/api/boss-unlock`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            apiKey: config.keys.dualBoss,
            encryptedCode: config.keys.boss2,
          }),
        })
      ),
    ]);

    assert.equal(res1.status, 200);
    assert.equal(res2.status, 200);
    const body1 = await res1.json();
    const body2 = await res2.json();
    assert.equal(body1.status, 'UNLOCKED');
    assert.equal(body1.sessionToken, body2.sessionToken);
    return body1.sessionToken;
  }

  test('1. Block-all-by-default reverse proxy blocks unauthenticated website traffic', async () => {
    const healthResp = await fetch(`${firewallHandle.url}/health`);
    assert.equal(healthResp.status, 200);

    const blockedGet = await fetch(`${firewallHandle.url}/`);
    assert.equal(blockedGet.status, 401);
    const body = await blockedGet.json();
    assert.equal(body.status, 'LOCKED');

    const blockedPost = await fetch(`${firewallHandle.url}/echo`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hello: 'world' }),
    });
    assert.equal(blockedPost.status, 401);
  });

  test('2. Dual-Boss rejects wrong keys, duplicate single-boss attempts, and sync timeouts', async () => {
    const badKey = await fetch(`${firewallHandle.url}/api/boss-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ apiKey: 'ak_wrong', encryptedCode: config.keys.boss1 }),
    });
    assert.equal(badKey.status, 401);

    const badCode = await fetch(`${firewallHandle.url}/api/boss-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ apiKey: config.keys.dualBoss, encryptedCode: 'ENC_B1_0000' }),
    });
    assert.equal(badCode.status, 401);

    // Same boss twice -> second gets 409 WAITING, first times out 408 LOCKED
    const firstReq = fetch(`${firewallHandle.url}/api/boss-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ apiKey: config.keys.dualBoss, encryptedCode: config.keys.boss1 }),
    });
    await new Promise((r) => setTimeout(r, 30));

    const dupReq = await fetch(`${firewallHandle.url}/api/boss-unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ apiKey: config.keys.dualBoss, encryptedCode: config.keys.boss1 }),
    });
    assert.equal(dupReq.status, 409);

    const timedOut = await firstReq;
    assert.equal(timedOut.status, 408);
  });

  test('3. Simultaneous Dual-Boss unlock grants upstream website proxy access & signed headers', async () => {
    const sessionToken = await unlockBothBosses();

    const getResp = await fetch(`${firewallHandle.url}/`, {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
    assert.equal(getResp.status, 200);
    const getBody = await getResp.json();
    assert.equal(getBody.message, 'Welcome to your protected Website Backend!');

    const postResp = await fetch(`${firewallHandle.url}/echo`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ examCode: 'CS-401' }),
    });
    assert.equal(postResp.status, 200);
    const postBody = await postResp.json();
    assert.deepEqual(postBody.receivedByWebsite, { examCode: 'CS-401' });

    await fetch(`${firewallHandle.url}/api/boss-logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
  });

  test('4. Full JSON Paper Pipeline: Split (+ decoys across 4 servers) -> Combine -> Verify', async () => {
    const sessionToken = await unlockBothBosses();
    const originalPages = [
      { section: 'A', questions: ['Q1: Define AES-GCM.', 'Q2: Define HKDF.'] },
      { section: 'B', questions: ['Q3: Explain XOR secret sharing.'] },
      { section: 'C', questions: ['Q4: Prove Ed25519 signature integrity.'] },
    ];

    // Wrong split key rejected
    const badSplit = await fetch(`${firewallHandle.url}/api/paper/split`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-split-key': 'ak_wrong',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ paperId: 'exam_json_1', title: 'Crypto Final', pages: originalPages }),
    });
    assert.equal(badSplit.status, 403);

    // Valid split
    const splitResp = await fetch(`${firewallHandle.url}/api/paper/split`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-split-key': config.keys.splitStore,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        paperId: 'exam_json_1',
        title: 'Crypto Final',
        pages: originalPages,
        decoyCount: 2,
      }),
    });
    assert.equal(splitResp.status, 201);
    const splitData = await splitResp.json();
    assert.equal(splitData.realPagesCount, 3);
    assert.equal(splitData.decoyPapersCount, 2);
    assert.equal(splitData.totalShardsStored, 9); // 3 real + 2*3 decoys

    // Ensure storage nodes reject unauthenticated access and store only ciphertext
    const unauthStorage = await fetch(`${storageHandles[0].url}/shards?paperId=exam_json_1`);
    assert.equal(unauthStorage.status, 401);

    const authStorage = await fetch(`${storageHandles[0].url}/shards?paperId=exam_json_1`, {
      headers: { 'x-storage-secret': config.storage.sharedSecret },
    });
    const rawStorageBody = await authStorage.text();
    assert.ok(!rawStorageBody.includes('Define AES-GCM'), 'Plaintext leaked on storage server!');

    // Wrong combine key rejected
    const badCombine = await fetch(`${firewallHandle.url}/api/paper/combine`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-combine-key': 'ak_wrong',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ paperId: 'exam_json_1' }),
    });
    assert.equal(badCombine.status, 403);

    // Valid combine fetches all 9 shards (real + decoys)
    const combineResp = await fetch(`${firewallHandle.url}/api/paper/combine`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-combine-key': config.keys.combine,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ paperId: 'exam_json_1' }),
    });
    assert.equal(combineResp.status, 200);
    const combineData = await combineResp.json();
    assert.equal(combineData.status, 'COMBINED_UNVERIFIED');
    assert.equal(combineData.totalShardsFetched, 9);

    // Wrong verify key rejected
    const badVerify = await fetch(`${firewallHandle.url}/api/paper/verify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-verify-key': 'ak_wrong',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ bundleId: combineData.bundleId }),
    });
    assert.equal(badVerify.status, 403);

    // Valid verify filters out 6 decoys and reconstructs exact 3-page paper
    const verifyResp = await fetch(`${firewallHandle.url}/api/paper/verify`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-verify-key': config.keys.verify,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ bundleId: combineData.bundleId }),
    });
    assert.equal(verifyResp.status, 200);
    const verifyData = await verifyResp.json();
    assert.equal(verifyData.status, 'VERIFIED_AUTHENTIC');
    assert.equal(verifyData.verifiedPagesCount, 3);
    assert.equal(verifyData.filteredDecoysCount, 6);
    assert.deepEqual(verifyData.paper.pages, originalPages);
  });

  test('5. Full PDF Paper Pipeline: Multipart PDF Split -> Atomic Retrieve & Reassemble', async () => {
    const sessionToken = await unlockBothBosses();
    const pdfBytes = await createSamplePdfBuffer(3);

    const form = new FormData();
    form.append('paperId', 'exam_pdf_1');
    form.append('title', 'Algorithms Midterm PDF');
    form.append('decoyCount', '2');
    form.append('file', new Blob([pdfBytes], { type: 'application/pdf' }), 'midterm.pdf');

    const splitResp = await fetch(`${firewallHandle.url}/api/paper/split`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-split-key': config.keys.splitStore,
      },
      body: form,
    });
    assert.equal(splitResp.status, 201);
    const splitData = await splitResp.json();
    assert.equal(splitData.format, 'pdf');
    assert.equal(splitData.realPagesCount, 3);
    assert.equal(splitData.totalShardsStored, 9);

    // Retrieve & verify atomically as downloadable PDF
    const retrieveResp = await fetch(`${firewallHandle.url}/api/paper/retrieve?download=pdf`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-combine-key': config.keys.combine,
        'x-verify-key': config.keys.verify,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ paperId: 'exam_pdf_1' }),
    });
    assert.equal(retrieveResp.status, 200);
    assert.equal(retrieveResp.headers.get('content-type'), 'application/pdf');

    const reassembledBytes = Buffer.from(await retrieveResp.arrayBuffer());
    const loadedDoc = await PDFDocument.load(reassembledBytes);
    assert.equal(loadedDoc.getPageCount(), 3);
  });

  test('6. Logout wipes masterKey from RAM and immediately re-locks firewall', async () => {
    const sessionToken = await unlockBothBosses();
    const sessionObj = sessionStoreRef.getSession(sessionToken);
    const keyRef = sessionObj.masterKey;
    assert.ok(keyRef.some((byte) => byte !== 0));

    const logoutResp = await fetch(`${firewallHandle.url}/api/boss-logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
    assert.equal(logoutResp.status, 200);

    // Verify Buffer was zeroed in memory
    assert.ok(keyRef.every((byte) => byte === 0));

    // Verify reverse proxy & paper routes are immediately locked again
    const retryProxy = await fetch(`${firewallHandle.url}/`, {
      headers: { Authorization: `Bearer ${sessionToken}` },
    });
    assert.equal(retryProxy.status, 401);
  });

  test('7. Tampered shard ciphertext on an isolated storage node is detected by AES-256-GCM', async () => {
    const sessionToken = await unlockBothBosses();
    const splitResp = await fetch(`${firewallHandle.url}/api/paper/split`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-split-key': config.keys.splitStore,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        paperId: 'exam_tamper_1',
        title: 'Tamper Check',
        pages: ['Page 1 question', 'Page 2 question'],
        decoyCount: 1,
      }),
    });
    assert.equal(splitResp.status, 201);

    // Tamper with the first shard on server_1
    const server1Dir = path.join(tmpDir, 'server_1');
    const files = fs.readdirSync(server1Dir).filter((f) => f.startsWith('exam_tamper_1__'));
    assert.ok(files.length >= 1);
    const targetFile = path.join(server1Dir, files[0]);
    const stored = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
    const ctBuf = Buffer.from(stored.encryptedRecord.ciphertext, 'base64');
    ctBuf[0] ^= 0xff;
    stored.encryptedRecord.ciphertext = ctBuf.toString('base64');
    fs.writeFileSync(targetFile, JSON.stringify(stored), 'utf8');

    const combineResp = await fetch(`${firewallHandle.url}/api/paper/combine`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sessionToken}`,
        'x-combine-key': config.keys.combine,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ paperId: 'exam_tamper_1' }),
    });
    assert.equal(combineResp.status, 200);
    const combineData = await combineResp.json();
    assert.equal(combineData.decryptionFailuresCount, 1);
  });
});
