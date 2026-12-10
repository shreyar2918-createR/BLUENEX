const crypto = require('crypto');
const { PDFDocument, StandardFonts, rgb } = require('pdf-lib');
const {
  encryptShardPayload,
  decryptShardPayload,
  signAuthenticPage,
  verifyAuthenticPage,
} = require('../security/crypto');

async function splitPdfToPageBuffers(pdfBuffer) {
  const srcDoc = await PDFDocument.load(pdfBuffer);
  const pageCount = srcDoc.getPageCount();
  if (pageCount === 0) {
    throw new Error('Uploaded PDF contains 0 pages.');
  }

  const buffers = [];
  for (let i = 0; i < pageCount; i++) {
    const singleDoc = await PDFDocument.create();
    const [copiedPage] = await singleDoc.copyPages(srcDoc, [i]);
    singleDoc.addPage(copiedPage);
    const bytes = await singleDoc.save();
    buffers.push(Buffer.from(bytes));
  }
  return buffers;
}

async function generateDecoyPdfPage(originalPageBuffer, decoyIdx, pageIdx) {
  const decoyDoc = await PDFDocument.load(originalPageBuffer);
  const font = await decoyDoc.embedFont(StandardFonts.Helvetica);
  const page = decoyDoc.getPage(0);
  const { width, height } = page.getSize();

  // Perturb page content cleanly so the decoy has distinct bytes & plausible decoy metadata
  page.drawText(`VARIANT-${decoyIdx + 1} / PAGE-${pageIdx + 1} / REF-${crypto.randomBytes(3).toString('hex')}`, {
    x: 24,
    y: Math.max(16, height - 20),
    size: 8,
    font,
    color: rgb(0.4, 0.4, 0.4),
  });
  page.drawRectangle({
    x: Math.max(10, width - 30),
    y: 10,
    width: 12,
    height: 12,
    color: rgb(0.95, 0.95, 0.95),
  });

  return Buffer.from(await decoyDoc.save());
}

async function assemblePdfFromPageBuffers(sortedPageBuffers) {
  const merged = await PDFDocument.create();
  for (const buf of sortedPageBuffers) {
    const pageDoc = await PDFDocument.load(buf);
    const [copied] = await merged.copyPages(pageDoc, [0]);
    merged.addPage(copied);
  }
  return Buffer.from(await merged.save());
}

function splitJsonToPageBuffers(pages) {
  if (!Array.isArray(pages) || pages.length === 0) {
    throw new Error('JSON paper must contain a non-empty "pages" array.');
  }
  return pages.map((pageContent, idx) =>
    Buffer.from(JSON.stringify({ pageNumber: idx + 1, content: pageContent }), 'utf8')
  );
}

function generateDecoyJsonPage(originalPageBuffer, decoyIdx, pageIdx) {
  const parsed = JSON.parse(originalPageBuffer.toString('utf8'));
  const decoyPayload = {
    pageNumber: parsed.pageNumber,
    content:
      typeof parsed.content === 'string'
        ? `[Alternative Set ${decoyIdx + 1} - Page ${pageIdx + 1}] ${parsed.content
            .split('')
            .reverse()
            .join('')
            .slice(0, 80)} [DECOY_HASH_${crypto.randomBytes(4).toString('hex')}]`
        : {
            ...parsed.content,
            variantSet: `SET_${decoyIdx + 1}`,
            questions: Array.isArray(parsed.content?.questions)
              ? parsed.content.questions.map((q, qi) => ({
                  ...(typeof q === 'object' && q !== null ? q : { prompt: String(q) }),
                  decoyNoise: `alt_${decoyIdx + 1}_${qi}_${crypto.randomBytes(2).toString('hex')}`,
                }))
              : `[Decoy Content ${crypto.randomBytes(4).toString('hex')}]`,
          },
  };
  return Buffer.from(JSON.stringify(decoyPayload), 'utf8');
}

function assembleJsonFromPageBuffers(sortedPageBuffers, title) {
  const pages = sortedPageBuffers.map((buf) => JSON.parse(buf.toString('utf8')).content);
  return {
    title: title || 'Untitled Question Paper',
    totalPages: pages.length,
    pages,
  };
}

/**
 * Splits a paper into encrypted page shards + encrypted decoy paper shards.
 * Every shard (real & decoy) is encrypted with AES-256-GCM so storage nodes
 * cannot distinguish authentic pages from decoys.
 */
async function prepareEncryptedShards({
  paperId,
  format,
  title,
  rawPdfBuffer,
  jsonPages,
  decoyCount,
  cryptoMaterial,
}) {
  let realPageBuffers;
  if (format === 'pdf') {
    realPageBuffers = await splitPdfToPageBuffers(rawPdfBuffer);
  } else if (format === 'json') {
    realPageBuffers = splitJsonToPageBuffers(jsonPages);
  } else {
    throw new Error(`Unsupported paper format: ${format}`);
  }

  const totalPages = realPageBuffers.length;
  const shards = [];

  // 1. Authentic paper pages (cryptographically watermarked + Ed25519 signed)
  for (let pageIndex = 0; pageIndex < totalPages; pageIndex++) {
    const contentBase64 = realPageBuffers[pageIndex].toString('base64');
    const shardId = `sh_${crypto.randomBytes(10).toString('hex')}`;
    const signature = signAuthenticPage(
      { paperId, pageIndex, totalPages, format, contentBase64 },
      cryptoMaterial
    );

    const payload = {
      paperId,
      title: title || 'Untitled Question Paper',
      format,
      pageIndex,
      totalPages,
      contentBase64,
      signature,
    };

    const aad = `${paperId}|${shardId}|v1`;
    shards.push({
      shardId,
      encryptedRecord: encryptShardPayload(payload, cryptoMaterial.encryptionKey, aad),
    });
  }

  // 2. Decoy / duplicate paper pages (encrypted identically, but invalid signature/watermark)
  for (let d = 0; d < decoyCount; d++) {
    for (let pageIndex = 0; pageIndex < totalPages; pageIndex++) {
      const decoyBuffer =
        format === 'pdf'
          ? await generateDecoyPdfPage(realPageBuffers[pageIndex], d, pageIndex)
          : generateDecoyJsonPage(realPageBuffers[pageIndex], d, pageIndex);

      const contentBase64 = decoyBuffer.toString('base64');
      const shardId = `sh_${crypto.randomBytes(10).toString('hex')}`;
      const decoyHash = crypto.createHash('sha256').update(decoyBuffer).digest('hex');

      const payload = {
        paperId,
        title: title || 'Untitled Question Paper',
        format,
        pageIndex,
        totalPages,
        contentBase64,
        signature: {
          contentSha256: decoyHash,
          watermarkHmac: crypto.randomBytes(32).toString('hex'),
          ed25519Signature: crypto.randomBytes(64).toString('base64'),
        },
      };

      const aad = `${paperId}|${shardId}|v1`;
      shards.push({
        shardId,
        encryptedRecord: encryptShardPayload(payload, cryptoMaterial.encryptionKey, aad),
      });
    }
  }

  return {
    realPagesCount: totalPages,
    decoyPapersCount: decoyCount,
    totalShardsCount: shards.length,
    shards,
  };
}

function decryptCombinedShards(storedShards, cryptoMaterial) {
  const decrypted = [];
  const decryptionFailures = [];

  for (const item of storedShards) {
    try {
      const payload = decryptShardPayload(item.encryptedRecord, cryptoMaterial.encryptionKey);
      decrypted.push({
        shardId: item.shardId,
        sourceServer: item.sourceServer || item.serverId,
        payload,
      });
    } catch (err) {
      decryptionFailures.push({
        shardId: item.shardId,
        sourceServer: item.sourceServer || item.serverId,
        reason: err.message,
      });
    }
  }

  return { decrypted, decryptionFailures };
}

async function filterAndReassemblePaper(decryptedShards, cryptoMaterial) {
  const authenticByIndex = new Map();
  const rejectedShards = [];

  let detectedFormat = null;
  let detectedTitle = null;
  let expectedTotalPages = null;

  for (const item of decryptedShards) {
    const check = verifyAuthenticPage(item.payload, cryptoMaterial);
    if (!check.valid) {
      rejectedShards.push({
        shardId: item.shardId,
        sourceServer: item.sourceServer,
        pageIndex: item.payload?.pageIndex,
        reason: check.reason,
      });
      continue;
    }

    const { pageIndex, totalPages, format, title, contentBase64 } = item.payload;
    if (authenticByIndex.has(pageIndex)) {
      rejectedShards.push({
        shardId: item.shardId,
        sourceServer: item.sourceServer,
        pageIndex,
        reason: 'DUPLICATE_AUTHENTIC_PAGE_INDEX',
      });
      continue;
    }

    detectedFormat = detectedFormat || format;
    detectedTitle = detectedTitle || title;
    expectedTotalPages = expectedTotalPages || totalPages;

    authenticByIndex.set(pageIndex, {
      shardId: item.shardId,
      sourceServer: item.sourceServer,
      pageBuffer: Buffer.from(contentBase64, 'base64'),
    });
  }

  if (authenticByIndex.size === 0 || !expectedTotalPages) {
    throw new Error('Verification failed: no authentic question paper pages passed cryptographic checks.');
  }

  const orderedBuffers = [];
  const pageProvenance = [];
  for (let i = 0; i < expectedTotalPages; i++) {
    const entry = authenticByIndex.get(i);
    if (!entry) {
      throw new Error(`Paper incomplete after filtering: missing verified page index ${i}.`);
    }
    orderedBuffers.push(entry.pageBuffer);
    pageProvenance.push({
      pageIndex: i,
      shardId: entry.shardId,
      sourceServer: entry.sourceServer,
    });
  }

  if (detectedFormat === 'pdf') {
    const pdfBuffer = await assemblePdfFromPageBuffers(orderedBuffers);
    return {
      format: 'pdf',
      title: detectedTitle,
      totalPages: expectedTotalPages,
      pdfBuffer,
      verifiedPagesCount: orderedBuffers.length,
      filteredDecoysCount: rejectedShards.length,
      rejectedShards,
      pageProvenance,
    };
  }

  const paperJson = assembleJsonFromPageBuffers(orderedBuffers, detectedTitle);
  return {
    format: 'json',
    title: detectedTitle,
    totalPages: expectedTotalPages,
    paper: paperJson,
    verifiedPagesCount: orderedBuffers.length,
    filteredDecoysCount: rejectedShards.length,
    rejectedShards,
    pageProvenance,
  };
}

module.exports = {
  prepareEncryptedShards,
  decryptCombinedShards,
  filterAndReassemblePaper,
};
