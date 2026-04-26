/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Immutable Forensic Ledger (Cryptographic Singly Linked List)
 * ════════════════════════════════════════════════════════════════════════════════
 *  Append-only chain-of-custody for malicious packets.  Each block contains:
 *    • Packet metadata and payload snapshot
 *    • SHA-256 hash of the previous block
 *    • SHA-256 hash of THIS block (over all above fields)
 *
 *  malloc is used here because block creation is RARE (only on threat
 *  detection), not in the hot ingestion path.
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Internal — Block Hash Computation
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Compute the SHA-256 hash of a block.  The hash covers:
 *   prev_hash | index | timestamp | meta | payload_len | payload
 *
 * This creates an unbreakable chain — modifying any field in any block
 * invalidates all subsequent hashes.
 */
static void compute_block_hash(const ns_ledger_block *block,
                               uint8_t out[NS_SHA256_DIGEST_SIZE])
{
    ns_sha256_ctx ctx;
    ns_sha256_init(&ctx);

    /* Hash the previous block's hash (chain linkage) */
    ns_sha256_update(&ctx, block->prev_hash, NS_SHA256_DIGEST_SIZE);

    /* Hash the block index */
    ns_sha256_update(&ctx, (const uint8_t *)&block->index, sizeof(block->index));

    /* Hash the timestamp */
    ns_sha256_update(&ctx, (const uint8_t *)&block->timestamp,
                     sizeof(block->timestamp));

    /* Hash the packet metadata */
    ns_sha256_update(&ctx, (const uint8_t *)&block->meta, sizeof(block->meta));

    /* Hash the payload length */
    ns_sha256_update(&ctx, (const uint8_t *)&block->payload_len,
                     sizeof(block->payload_len));

    /* Hash the raw payload */
    ns_sha256_update(&ctx, block->payload, block->payload_len);

    ns_sha256_final(&ctx, out);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Initialization / Teardown
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_ledger_init — Create the genesis block.
 *
 * The genesis block has a zeroed prev_hash and empty payload.
 * It serves as the root of the chain.
 */
int ns_ledger_init(ns_forensic_ledger *ledger)
{
    ledger->genesis = NULL;
    ledger->tail    = NULL;
    ledger->length  = 0;

    pthread_mutex_init(&ledger->lock, NULL);

    /* Create genesis block */
    ns_ledger_block *genesis = calloc(1, sizeof(ns_ledger_block));
    if (!genesis) return -1;

    genesis->index = 0;
    genesis->next  = NULL;
    ns_clock_now(&genesis->timestamp);

    /* prev_hash is all zeros for genesis */
    memset(genesis->prev_hash, 0, NS_SHA256_DIGEST_SIZE);

    /* Compute self hash */
    compute_block_hash(genesis, genesis->self_hash);

    ledger->genesis = genesis;
    ledger->tail    = genesis;
    ledger->length  = 1;

    NS_LOG_INFO("Forensic ledger initialized (genesis block created)");

    return 0;
}

/*
 * ns_ledger_destroy — Walk the chain and free all blocks.
 */
void ns_ledger_destroy(ns_forensic_ledger *ledger)
{
    ns_ledger_block *current = ledger->genesis;
    while (current) {
        ns_ledger_block *next = current->next;
        free(current);
        current = next;
    }

    ledger->genesis = NULL;
    ledger->tail    = NULL;
    ledger->length  = 0;

    pthread_mutex_destroy(&ledger->lock);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Commit (Append New Block)
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_ledger_commit — Forge a new block from a malicious packet and append
 *                    it to the chain.
 *
 * Steps:
 *   1. Allocate a new block
 *   2. Copy prev_hash from current tail's self_hash
 *   3. Copy metadata and payload
 *   4. Compute this block's self_hash
 *   5. Link to chain
 *
 * Returns 0 on success, -1 on allocation failure.
 */
int ns_ledger_commit(ns_forensic_ledger *ledger,
                     const ns_packet_meta *meta,
                     const uint8_t *payload, uint16_t payload_len)
{
    ns_ledger_block *block = calloc(1, sizeof(ns_ledger_block));
    if (!block) return -1;

    pthread_mutex_lock(&ledger->lock);

    /* Chain linkage: copy tail's hash as our prev_hash */
    memcpy(block->prev_hash, ledger->tail->self_hash, NS_SHA256_DIGEST_SIZE);

    /* Block metadata */
    block->index = ledger->length;
    ns_clock_now(&block->timestamp);
    block->meta  = *meta;
    block->next  = NULL;

    /* Copy payload (truncate to max) */
    block->payload_len = (payload_len > NS_LEDGER_PAYLOAD_MAX)
                         ? NS_LEDGER_PAYLOAD_MAX : payload_len;
    if (payload && block->payload_len > 0) {
        memcpy(block->payload, payload, block->payload_len);
    }

    /* Compute self hash */
    compute_block_hash(block, block->self_hash);

    /* Append to chain */
    ledger->tail->next = block;
    ledger->tail       = block;
    ledger->length++;

    pthread_mutex_unlock(&ledger->lock);

    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Chain Verification
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_ledger_verify — Walk the entire chain and verify hash integrity.
 *
 * For each block:
 *   1. Recompute self_hash and compare to stored value
 *   2. Verify prev_hash matches the previous block's self_hash
 *
 * Returns true if the entire chain is valid, false if any tampering
 * is detected.
 */
bool ns_ledger_verify(const ns_forensic_ledger *ledger)
{
    const ns_ledger_block *prev = NULL;
    const ns_ledger_block *curr = ledger->genesis;

    while (curr) {
        /* Recompute this block's hash */
        uint8_t computed[NS_SHA256_DIGEST_SIZE];
        compute_block_hash(curr, computed);

        /* Check self_hash integrity */
        if (memcmp(computed, curr->self_hash, NS_SHA256_DIGEST_SIZE) != 0) {
            NS_LOG_ERROR("Ledger integrity failure at block #%lu: "
                         "self_hash mismatch", (unsigned long)curr->index);
            return false;
        }

        /* Check chain linkage (skip genesis) */
        if (prev) {
            if (memcmp(curr->prev_hash, prev->self_hash,
                       NS_SHA256_DIGEST_SIZE) != 0) {
                NS_LOG_ERROR("Ledger integrity failure at block #%lu: "
                             "prev_hash mismatch", (unsigned long)curr->index);
                return false;
            }
        }

        prev = curr;
        curr = curr->next;
    }

    return true;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Binary Serialization / Deserialization
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Serialization format (per block):
 *   [prev_hash: 32B][self_hash: 32B][index: 8B][timestamp: 16B]
 *   [meta: sizeof(ns_packet_meta)][payload_len: 2B][payload: payload_len B]
 */

int ns_ledger_save(const ns_forensic_ledger *ledger, const char *path)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        NS_LOG_ERROR("Failed to open ledger file for writing: %s", path);
        return -1;
    }

    /* Write chain length header */
    uint64_t length = ledger->length;
    fwrite(&length, sizeof(length), 1, fp);

    const ns_ledger_block *block = ledger->genesis;
    while (block) {
        fwrite(block->prev_hash,  NS_SHA256_DIGEST_SIZE, 1, fp);
        fwrite(block->self_hash,  NS_SHA256_DIGEST_SIZE, 1, fp);
        fwrite(&block->index,     sizeof(block->index), 1, fp);
        fwrite(&block->timestamp, sizeof(block->timestamp), 1, fp);
        fwrite(&block->meta,      sizeof(block->meta), 1, fp);
        fwrite(&block->payload_len, sizeof(block->payload_len), 1, fp);
        if (block->payload_len > 0) {
            fwrite(block->payload, block->payload_len, 1, fp);
        }

        block = block->next;
    }

    fclose(fp);

    NS_LOG_INFO("Ledger saved: %lu blocks → %s",
                (unsigned long)ledger->length, path);
    return 0;
}

int ns_ledger_load(ns_forensic_ledger *ledger, const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        /* File doesn't exist — not an error, just no prior data */
        return -1;
    }

    uint64_t length;
    if (fread(&length, sizeof(length), 1, fp) != 1) {
        fclose(fp);
        return -1;
    }

    for (uint64_t i = 0; i < length; i++) {
        ns_ledger_block *block = calloc(1, sizeof(ns_ledger_block));
        if (!block) {
            fclose(fp);
            return -1;
        }

        if (fread(block->prev_hash,  NS_SHA256_DIGEST_SIZE, 1, fp) != 1 ||
            fread(block->self_hash,  NS_SHA256_DIGEST_SIZE, 1, fp) != 1 ||
            fread(&block->index,     sizeof(block->index), 1, fp) != 1 ||
            fread(&block->timestamp, sizeof(block->timestamp), 1, fp) != 1 ||
            fread(&block->meta,      sizeof(block->meta), 1, fp) != 1 ||
            fread(&block->payload_len, sizeof(block->payload_len), 1, fp) != 1) {
            free(block);
            fclose(fp);
            return -1;
        }

        if (block->payload_len > 0 && block->payload_len <= NS_LEDGER_PAYLOAD_MAX) {
            if (fread(block->payload, block->payload_len, 1, fp) != 1) {
                free(block);
                fclose(fp);
                return -1;
            }
        }

        block->next = NULL;

        if (i == 0) {
            /* Replace genesis */
            if (ledger->genesis) free(ledger->genesis);
            ledger->genesis = block;
            ledger->tail    = block;
        } else {
            ledger->tail->next = block;
            ledger->tail       = block;
        }
    }

    ledger->length = length;
    fclose(fp);

    NS_LOG_INFO("Ledger loaded: %lu blocks from %s",
                (unsigned long)length, path);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Latest Block Access
 * ══════════════════════════════════════════════════════════════════════════════ */

const ns_ledger_block *ns_ledger_latest(const ns_forensic_ledger *ledger)
{
    return ledger->tail;
}
