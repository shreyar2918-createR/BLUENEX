const crypto = require('crypto');

// PKCS#8 DER prefix for a 32-byte raw Ed25519 private key seed (RFC 8410)
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * Constant-time string comparison via SHA-256 digest normalization so length
 * differences do not short-circuit timing.
 */
function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB) && a.length === b.length;
}

/**
 * Reconstructs the 256-bit (32-byte) master key by XORing Boss 1 and Boss 2
 * encrypted hex codes in memory. Caller is responsible for calling .fill(0)
 * when done.
 */
function reconstructMasterKey(code1, code2) {
  const hex1 = String(code1).replace(/^ENC_B1_/, '');
  const hex2 = String(code2).replace(/^ENC_B2_/, '');

  if (!/^[0-9a-fA-F]{64}$/.test(hex1) || !/^[0-9a-fA-F]{64}$/.test(hex2)) {
    throw new Error('Encrypted boss codes must contain 64 hex characters (256 bits) after prefix.');
  }

  const buf1 = Buffer.from(hex1, 'hex');
  const buf2 = Buffer.from(hex2, 'hex');
  const masterKey = Buffer.alloc(32);

  for (let i = 0; i < 32; i++) {
    masterKey[i] = buf1[i] ^ buf2[i];
  }

  buf1.fill(0);
  buf2.fill(0);
  return masterKey;
}

/**
 * Derives purpose-separated subkeys from the 256-bit Dual-Boss masterKey using HKDF-SHA256:
 * - encryptionKey: 32 bytes for AES-256-GCM shard encryption
 * - watermarkKey: 32 bytes for HMAC-SHA256 real-vs-decoy watermarking
 * - ed25519PrivateKey / ed25519PublicKey: deterministic asymmetric signature pair
 */
function deriveSessionCryptoMaterial(masterKey, paperId) {
  const salt = crypto.createHash('sha256').update(`paper-firewall:${paperId}`).digest();

  const encryptionKey = Buffer.from(
    crypto.hkdfSync('sha256', masterKey, salt, Buffer.from('aes-256-gcm-page-encryption'), 32)
  );
  const watermarkKey = Buffer.from(
    crypto.hkdfSync('sha256', masterKey, salt, Buffer.from('hmac-sha256-watermark'), 32)
  );
  const edSeed = Buffer.from(
    crypto.hkdfSync('sha256', masterKey, salt, Buffer.from('ed25519-page-signature'), 32)
  );

  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, edSeed]);
  const ed25519PrivateKey = crypto.createPrivateKey({
    key: pkcs8Der,
    format: 'der',
    type: 'pkcs8',
  });
  const ed25519PublicKey = crypto.createPublicKey(ed25519PrivateKey);

  edSeed.fill(0);
  pkcs8Der.fill(0);

  return {
    encryptionKey,
    watermarkKey,
    ed25519PrivateKey,
    ed25519PublicKey,
    wipe() {
      encryptionKey.fill(0);
      watermarkKey.fill(0);
    },
  };
}

/**
 * Encrypts a JSON-serializable payload with AES-256-GCM and binds metadata via AAD.
 */
function encryptShardPayload(payloadObj, encryptionKey, aadString) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey, iv);
  cipher.setAAD(Buffer.from(aadString, 'utf8'));

  const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  plaintext.fill(0);

  return {
    iv: iv.toString('base64'),
    authTag: authTag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
    aad: aadString,
  };
}

/**
 * Decrypts an AES-256-GCM encrypted shard payload and validates its AAD & authTag.
 */
function decryptShardPayload(encryptedRecord, encryptionKey) {
  const iv = Buffer.from(encryptedRecord.iv, 'base64');
  const authTag = Buffer.from(encryptedRecord.authTag, 'base64');
  const ciphertext = Buffer.from(encryptedRecord.ciphertext, 'base64');

  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey, iv);
  decipher.setAAD(Buffer.from(encryptedRecord.aad, 'utf8'));
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(decrypted.toString('utf8'));
}

/**
 * Signs an authentic question-paper page with both HMAC-SHA256 watermark and Ed25519 signature.
 */
function signAuthenticPage({ paperId, pageIndex, totalPages, format, contentBase64 }, cryptoMaterial) {
  const contentSha256 = crypto
    .createHash('sha256')
    .update(Buffer.from(contentBase64, 'base64'))
    .digest('hex');

  const canonical = `${paperId}|${pageIndex}|${totalPages}|${format}|${contentSha256}|AUTHENTIC_ORIGINAL`;

  const watermarkHmac = crypto
    .createHmac('sha256', cryptoMaterial.watermarkKey)
    .update(canonical)
    .digest('hex');

  const ed25519Signature = crypto
    .sign(null, Buffer.from(canonical, 'utf8'), cryptoMaterial.ed25519PrivateKey)
    .toString('base64');

  return {
    contentSha256,
    watermarkHmac,
    ed25519Signature,
  };
}

/**
 * Verifies whether a decrypted page carries valid cryptographic watermark + Ed25519 signature.
 */
function verifyAuthenticPage(pagePayload, cryptoMaterial) {
  if (!pagePayload || typeof pagePayload.contentBase64 !== 'string' || !pagePayload.signature) {
    return { valid: false, reason: 'MISSING_SIGNATURE_FIELDS' };
  }

  const computedHash = crypto
    .createHash('sha256')
    .update(Buffer.from(pagePayload.contentBase64, 'base64'))
    .digest('hex');

  if (!timingSafeEqualStr(computedHash, pagePayload.signature.contentSha256 || '')) {
    return { valid: false, reason: 'CONTENT_HASH_MISMATCH' };
  }

  const canonical = `${pagePayload.paperId}|${pagePayload.pageIndex}|${pagePayload.totalPages}|${pagePayload.format}|${computedHash}|AUTHENTIC_ORIGINAL`;

  const expectedHmac = crypto
    .createHmac('sha256', cryptoMaterial.watermarkKey)
    .update(canonical)
    .digest('hex');

  if (!timingSafeEqualStr(expectedHmac, pagePayload.signature.watermarkHmac || '')) {
    return { valid: false, reason: 'WATERMARK_HMAC_INVALID' };
  }

  let sigOk = false;
  try {
    sigOk = crypto.verify(
      null,
      Buffer.from(canonical, 'utf8'),
      cryptoMaterial.ed25519PublicKey,
      Buffer.from(pagePayload.signature.ed25519Signature || '', 'base64')
    );
  } catch {
    sigOk = false;
  }

  if (!sigOk) {
    return { valid: false, reason: 'ED25519_SIGNATURE_INVALID' };
  }

  return { valid: true, reason: 'VERIFIED_AUTHENTIC' };
}

function signProxyHeader(sessionId, timestamp, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(`${sessionId}:${timestamp}`)
    .digest('hex');
}

module.exports = {
  timingSafeEqualStr,
  reconstructMasterKey,
  deriveSessionCryptoMaterial,
  encryptShardPayload,
  decryptShardPayload,
  signAuthenticPage,
  verifyAuthenticPage,
  signProxyHeader,
};
