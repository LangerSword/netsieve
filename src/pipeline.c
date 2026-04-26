/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Analysis Pipeline (Orchestrator)
 * ════════════════════════════════════════════════════════════════════════════════
 *  Consumer thread that:
 *    1. Dequeues raw packets from the ingestion queue
 *    2. Dissects protocol layers via the dissector stack
 *    3. Checks source/destination IPs against the BST threat sieve
 *    4. Commits flagged packets to the immutable forensic ledger
 *    5. Updates the TUI threat feed
 *    6. Returns the pool node to the free list
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"
#include <string.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Worker Thread
 * ══════════════════════════════════════════════════════════════════════════════ */

static void *analysis_worker(void *arg)
{
    ns_analysis_pipeline *pipe = (ns_analysis_pipeline *)arg;
    ns_dissector_stack    stack;

    ns_stack_init(&stack);

    NS_LOG_INFO("Analysis pipeline started");

    while (pipe->running) {
        /* Blocking dequeue — waits on condvar */
        ns_pool_node *node = ns_queue_dequeue(pipe->queue);

        if (!node || !pipe->running) {
            if (node) {
                ns_pool_release(pipe->pool, node);
            }
            break;
        }

        /* ── Step 1: Protocol Dissection ── */
        int rc = ns_dissect_packet(node->raw, node->meta.packet_len,
                                   &stack, &node->meta);

        if (rc < 0) {
            /* Malformed packet — release and move on */
            ns_pool_release(pipe->pool, node);
            pipe->packets_analyzed++;
            continue;
        }

        /* ── Step 2: Threat Sieve Lookup ── */
        bool src_threat = ns_bst_lookup(pipe->sieve, node->meta.src_ip);
        bool dst_threat = ns_bst_lookup(pipe->sieve, node->meta.dst_ip);

        node->meta.is_threat = src_threat || dst_threat;

        /* ── Step 3: Commit to Ledger (if threat) ── */
        if (node->meta.is_threat) {
            pipe->threats_detected++;

            /* Determine payload start and length from the dissected stack */
            const ns_layer_data *top = ns_stack_peek(&stack);
            const uint8_t *payload_ptr = NULL;
            uint16_t payload_len = 0;

            if (top && top->payload_len > 0) {
                payload_ptr = top->header_start + top->header_len;
                payload_len = top->payload_len;
            }

            ns_ledger_commit(pipe->ledger, &node->meta,
                             payload_ptr, payload_len);

            /* ── Step 4: Update TUI threat feed ── */
            if (pipe->tui) {
                ns_threat_feed *feed = &pipe->tui->threat_feed;

                int idx = (feed->head + feed->count) % NS_THREAT_FEED_MAX;
                if (feed->count >= NS_THREAT_FEED_MAX) {
                    /* Overwrite oldest entry */
                    feed->head = (feed->head + 1) % NS_THREAT_FEED_MAX;
                } else {
                    feed->count++;
                }

                ns_threat_entry *entry = &feed->entries[idx];
                ns_ip_to_str(node->meta.src_ip, entry->src_ip);
                ns_ip_to_str(node->meta.dst_ip, entry->dst_ip);
                entry->src_port  = node->meta.src_port;
                entry->dst_port  = node->meta.dst_port;
                entry->protocol  = node->meta.protocol;
                entry->timestamp = node->meta.timestamp;
            }
        }

        pipe->packets_analyzed++;

        /* ── Step 5: Return node to pool ── */
        ns_pool_release(pipe->pool, node);
    }

    NS_LOG_INFO("Analysis pipeline exiting (%lu analyzed, %lu threats)",
                (unsigned long)pipe->packets_analyzed,
                (unsigned long)pipe->threats_detected);

    return NULL;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Lifecycle
 * ══════════════════════════════════════════════════════════════════════════════ */

int ns_pipeline_init(ns_analysis_pipeline *pipe,
                     ns_object_pool *pool,
                     ns_ingestion_queue *queue,
                     ns_threat_sieve *sieve,
                     ns_forensic_ledger *ledger,
                     ns_tui_engine *tui)
{
    memset(pipe, 0, sizeof(ns_analysis_pipeline));
    pipe->pool   = pool;
    pipe->queue  = queue;
    pipe->sieve  = sieve;
    pipe->ledger = ledger;
    pipe->tui    = tui;

    return 0;
}

void ns_pipeline_destroy(ns_analysis_pipeline *pipe)
{
    (void)pipe;
    /* Nothing to free — all resources are owned by other subsystems */
}

int ns_pipeline_start(ns_analysis_pipeline *pipe)
{
    pipe->running = true;

    if (pthread_create(&pipe->worker_thread, NULL,
                       analysis_worker, pipe) != 0) {
        NS_LOG_ERROR("Failed to create analysis thread");
        pipe->running = false;
        return -1;
    }

    return 0;
}

void ns_pipeline_stop(ns_analysis_pipeline *pipe)
{
    pipe->running = false;

    /* Signal the condvar to wake the blocked dequeue */
    pthread_cond_signal(&pipe->queue->not_empty);

    pthread_join(pipe->worker_thread, NULL);

    NS_LOG_INFO("Analysis pipeline stopped");
}
