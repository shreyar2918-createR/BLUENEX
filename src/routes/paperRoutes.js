const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const { deriveSessionCryptoMaterial } = require('../security/crypto');
const {
  prepareEncryptedShards,
  decryptCombinedShards,
  filterAndReassemblePaper,
} = require('../paper/paperProcessor');

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 20 * 1024 * 1024 },
});

function createPaperRouter(config, firewall, storageAdapter, auditLogger) {
  const router = express.Router();

  const requireSplitKey = firewall.requireStageApiKey(
    config.keys.splitStore,
    'Page-Split & Storage',
    ['x-split-key', 'x-api-key']
  );
  const requireCombineKey = firewall.requireStageApiKey(
    config.keys.combine,
    'Server Merge & Combine',
    ['x-combine-key', 'x-api-key']
  );
  const requireVerifyKey = firewall.requireStageApiKey(
    config.keys.verify,
    'Original vs. Duplicate Filter',
    ['x-verify-key', 'x-api-key']
  );

  // Stage 1: Split Pages + Generate Decoys + Encrypt + Distribute to 4 Isolated Servers
  router.post(
    '/api/paper/split',
    firewall.requireDualBossSession,
    upload.single('file'),
    requireSplitKey,
    async (req, res) => {
      let cryptoMaterial = null;
      try {
        const paperId = (req.body?.paperId || `paper_${crypto.randomBytes(6).toString('hex')}`).replace(
          /[^a-zA-Z0-9_-]/g,
          ''
        );
        const title = req.body?.title || 'Confidential Question Paper';
        const decoyCount = req.body?.decoyCount
          ? Math.max(1, Math.min(10, Number(req.body.decoyCount)))
          : config.storage.decoyCount;

        let format = req.body?.format;
        let rawPdfBuffer = null;
        let jsonPages = null;

        if (req.file) {
          format = 'pdf';
          rawPdfBuffer = req.file.buffer;
        } else if (format === 'pdf' && req.body?.pdfBase64) {
          rawPdfBuffer = Buffer.from(req.body.pdfBase64, 'base64');
        } else if (req.body?.pages) {
          format = 'json';
          jsonPages = typeof req.body.pages === 'string' ? JSON.parse(req.body.pages) : req.body.pages;
        } else {
          return res.status(400).json({
            status: 'BAD_REQUEST',
            message: 'Provide a multipart PDF file, pdfBase64 with format="pdf", or a JSON pages array.',
          });
        }

        cryptoMaterial = deriveSessionCryptoMaterial(req.bossSession.masterKey, paperId);

        const prepared = await prepareEncryptedShards({
          paperId,
          format,
          title,
          rawPdfBuffer,
          jsonPages,
          decoyCount,
          cryptoMaterial,
        });

        const distribution = await storageAdapter.distributeShards(paperId, prepared.shards);

        auditLogger.log('PAPER_SPLIT_AND_DISTRIBUTED', {
          sessionId: req.bossSession.sessionId,
          paperId,
          format,
          realPagesCount: prepared.realPagesCount,
          decoyPapersCount: prepared.decoyPapersCount,
          totalShardsCount: prepared.totalShardsCount,
          distribution,
        });

        return res.status(201).json({
          status: 'SPLIT_AND_DISTRIBUTED',
          paperId,
          format,
          realPagesCount: prepared.realPagesCount,
          decoyPapersCount: prepared.decoyPapersCount,
          totalShardsStored: prepared.totalShardsCount,
          distribution,
        });
      } catch (err) {
        auditLogger.log('PAPER_SPLIT_ERROR', {
          sessionId: req.bossSession?.sessionId,
          error: err.message,
        });
        return res.status(400).json({ status: 'ERROR', message: err.message });
      } finally {
        if (cryptoMaterial) cryptoMaterial.wipe();
      }
    }
  );

  // Stage 2: Pull & Combine All Shards (Real + Decoys Together) from Isolated Servers
  router.post(
    '/api/paper/combine',
    firewall.requireDualBossSession,
    requireCombineKey,
    async (req, res) => {
      let cryptoMaterial = null;
      try {
        const paperId = String(req.body?.paperId || '').replace(/[^a-zA-Z0-9_-]/g, '');
        if (!paperId) {
          return res.status(400).json({ status: 'BAD_REQUEST', message: 'paperId is required.' });
        }

        const storedShards = await storageAdapter.fetchAllShardsForPaper(paperId);
        if (storedShards.length === 0) {
          return res.status(404).json({
            status: 'NOT_FOUND',
            message: `No shards found across isolated servers for paperId "${paperId}".`,
          });
        }

        cryptoMaterial = deriveSessionCryptoMaterial(req.bossSession.masterKey, paperId);
        const { decrypted, decryptionFailures } = decryptCombinedShards(storedShards, cryptoMaterial);

        const bundleId = `bnd_${crypto.randomBytes(12).toString('hex')}`;
        req.bossSession.combinedBundles.set(bundleId, {
          paperId,
          createdAt: Date.now(),
          decryptedShards: decrypted,
          decryptionFailures,
        });

        auditLogger.log('PAPER_COMBINED_UNVERIFIED', {
          sessionId: req.bossSession.sessionId,
          paperId,
          bundleId,
          totalShardsFetched: storedShards.length,
          decryptedCount: decrypted.length,
          decryptionFailuresCount: decryptionFailures.length,
        });

        return res.json({
          status: 'COMBINED_UNVERIFIED',
          bundleId,
          paperId,
          serversQueried: config.storage.nodes.length,
          totalShardsFetched: storedShards.length,
          decryptedCount: decrypted.length,
          decryptionFailuresCount: decryptionFailures.length,
          note: 'Bundle contains both original and decoy/duplicate pages. Call /api/paper/verify with VERIFY_API_KEY to isolate the authentic paper.',
        });
      } catch (err) {
        auditLogger.log('PAPER_COMBINE_ERROR', {
          sessionId: req.bossSession?.sessionId,
          error: err.message,
        });
        return res.status(500).json({ status: 'ERROR', message: err.message });
      } finally {
        if (cryptoMaterial) cryptoMaterial.wipe();
      }
    }
  );

  // Stage 3: Verify Cryptographic Signatures & Watermarks to Filter Real vs. Decoy Papers
  router.post(
    '/api/paper/verify',
    firewall.requireDualBossSession,
    requireVerifyKey,
    async (req, res) => {
      let cryptoMaterial = null;
      try {
        const bundleId = req.body?.bundleId;
        if (!bundleId || !req.bossSession.combinedBundles.has(bundleId)) {
          return res.status(404).json({
            status: 'NOT_FOUND',
            message: 'Combined bundle not found in active session. Run /api/paper/combine first.',
          });
        }

        const bundle = req.bossSession.combinedBundles.get(bundleId);
        req.bossSession.combinedBundles.delete(bundleId);

        cryptoMaterial = deriveSessionCryptoMaterial(req.bossSession.masterKey, bundle.paperId);
        const result = await filterAndReassemblePaper(bundle.decryptedShards, cryptoMaterial);

        auditLogger.log('PAPER_VERIFIED_AND_FILTERED', {
          sessionId: req.bossSession.sessionId,
          paperId: bundle.paperId,
          format: result.format,
          verifiedPagesCount: result.verifiedPagesCount,
          filteredDecoysCount: result.filteredDecoysCount,
        });

        if (result.format === 'pdf' && req.query.download === 'pdf') {
          res.setHeader('Content-Type', 'application/pdf');
          res.setHeader('Content-Disposition', `attachment; filename="${bundle.paperId}.pdf"`);
          res.setHeader('X-Verified-Pages', String(result.verifiedPagesCount));
          res.setHeader('X-Filtered-Decoys', String(result.filteredDecoysCount));
          return res.send(result.pdfBuffer);
        }

        const responseBody = {
          status: 'VERIFIED_AUTHENTIC',
          paperId: bundle.paperId,
          format: result.format,
          title: result.title,
          totalPages: result.totalPages,
          verifiedPagesCount: result.verifiedPagesCount,
          filteredDecoysCount: result.filteredDecoysCount,
          pageProvenance: result.pageProvenance,
          rejectedShards: result.rejectedShards,
        };

        if (result.format === 'pdf') {
          responseBody.pdfBase64 = result.pdfBuffer.toString('base64');
        } else {
          responseBody.paper = result.paper;
        }

        return res.json(responseBody);
      } catch (err) {
        auditLogger.log('PAPER_VERIFY_FAILED', {
          sessionId: req.bossSession?.sessionId,
          error: err.message,
        });
        return res.status(422).json({ status: 'VERIFICATION_FAILED', message: err.message });
      } finally {
        if (cryptoMaterial) cryptoMaterial.wipe();
      }
    }
  );

  // Combined Atomic Endpoint (Requires BOTH x-combine-key AND x-verify-key + Dual-Boss Session)
  router.post(
    '/api/paper/retrieve',
    firewall.requireDualBossSession,
    firewall.requireStageApiKey(config.keys.combine, 'Server Merge & Combine', ['x-combine-key']),
    firewall.requireStageApiKey(config.keys.verify, 'Original vs. Duplicate Filter', ['x-verify-key']),
    async (req, res) => {
      let cryptoMaterial = null;
      try {
        const paperId = String(req.body?.paperId || '').replace(/[^a-zA-Z0-9_-]/g, '');
        if (!paperId) {
          return res.status(400).json({ status: 'BAD_REQUEST', message: 'paperId is required.' });
        }

        const storedShards = await storageAdapter.fetchAllShardsForPaper(paperId);
        if (storedShards.length === 0) {
          return res.status(404).json({ status: 'NOT_FOUND', message: `No shards found for "${paperId}".` });
        }

        cryptoMaterial = deriveSessionCryptoMaterial(req.bossSession.masterKey, paperId);
        const { decrypted } = decryptCombinedShards(storedShards, cryptoMaterial);
        const result = await filterAndReassemblePaper(decrypted, cryptoMaterial);

        auditLogger.log('PAPER_RETRIEVED_AND_VERIFIED', {
          sessionId: req.bossSession.sessionId,
          paperId,
          format: result.format,
          verifiedPagesCount: result.verifiedPagesCount,
          filteredDecoysCount: result.filteredDecoysCount,
        });

        if (result.format === 'pdf' && req.query.download === 'pdf') {
          res.setHeader('Content-Type', 'application/pdf');
          res.setHeader('Content-Disposition', `attachment; filename="${paperId}.pdf"`);
          return res.send(result.pdfBuffer);
        }

        const payload = {
          status: 'VERIFIED_AUTHENTIC',
          paperId,
          format: result.format,
          title: result.title,
          totalPages: result.totalPages,
          verifiedPagesCount: result.verifiedPagesCount,
          filteredDecoysCount: result.filteredDecoysCount,
          pageProvenance: result.pageProvenance,
          rejectedShards: result.rejectedShards,
        };

        if (result.format === 'pdf') {
          payload.pdfBase64 = result.pdfBuffer.toString('base64');
        } else {
          payload.paper = result.paper;
        }

        return res.json(payload);
      } catch (err) {
        auditLogger.log('PAPER_RETRIEVE_FAILED', {
          sessionId: req.bossSession?.sessionId,
          error: err.message,
        });
        return res.status(422).json({ status: 'ERROR', message: err.message });
      } finally {
        if (cryptoMaterial) cryptoMaterial.wipe();
      }
    }
  );

  router.delete(
    '/api/paper/:paperId',
    firewall.requireDualBossSession,
    requireSplitKey,
    async (req, res) => {
      const paperId = String(req.params.paperId || '').replace(/[^a-zA-Z0-9_-]/g, '');
      await storageAdapter.deletePaperShards(paperId);
      auditLogger.log('PAPER_SHARDS_DELETED', {
        sessionId: req.bossSession.sessionId,
        paperId,
      });
      return res.json({ status: 'DELETED', paperId });
    }
  );

  return router;
}

module.exports = { createPaperRouter };
