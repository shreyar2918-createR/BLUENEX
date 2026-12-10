const crypto = require('crypto');

class HttpStorageAdapter {
  constructor({ nodes, sharedSecret }) {
    this.nodes = nodes;
    this.sharedSecret = sharedSecret;
  }

  /**
   * Shuffles and distributes all encrypted shards (real + decoys together)
   * across all isolated storage servers so no server holds a contiguous paper.
   */
  async distributeShards(paperId, shards) {
    const shuffled = [...shards];
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = crypto.randomInt(0, i + 1);
      [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
    }

    const distribution = {};
    this.nodes.forEach((_, idx) => {
      distribution[`server_${idx + 1}`] = 0;
    });

    await Promise.all(
      shuffled.map(async (shard, index) => {
        const nodeIndex = index % this.nodes.length;
        const baseUrl = this.nodes[nodeIndex];
        const serverName = `server_${nodeIndex + 1}`;
        distribution[serverName] += 1;

        const resp = await fetch(`${baseUrl}/shards/${encodeURIComponent(shard.shardId)}`, {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            'x-storage-secret': this.sharedSecret,
          },
          body: JSON.stringify({
            paperId,
            encryptedRecord: shard.encryptedRecord,
          }),
        });

        if (!resp.ok) {
          const text = await resp.text();
          throw new Error(`Storage node ${serverName} failed (${resp.status}): ${text}`);
        }
      })
    );

    return distribution;
  }

  /**
   * Pulls all scattered shards (real + decoys) for a paperId from all isolated
   * servers simultaneously.
   */
  async fetchAllShardsForPaper(paperId) {
    const results = await Promise.all(
      this.nodes.map(async (baseUrl, idx) => {
        const serverName = `server_${idx + 1}`;
        const resp = await fetch(
          `${baseUrl}/shards?paperId=${encodeURIComponent(paperId)}`,
          {
            method: 'GET',
            headers: {
              'x-storage-secret': this.sharedSecret,
            },
          }
        );

        if (!resp.ok) {
          const text = await resp.text();
          throw new Error(`Combine fetch from ${serverName} failed (${resp.status}): ${text}`);
        }

        const data = await resp.json();
        return (data.shards || []).map((s) => ({ ...s, sourceServer: serverName }));
      })
    );

    return results.flat();
  }

  async deletePaperShards(paperId) {
    await Promise.all(
      this.nodes.map(async (baseUrl) => {
        await fetch(`${baseUrl}/shards/paper/${encodeURIComponent(paperId)}`, {
          method: 'DELETE',
          headers: {
            'x-storage-secret': this.sharedSecret,
          },
        });
      })
    );
  }
}

module.exports = { HttpStorageAdapter };
