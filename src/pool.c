/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Object Pool (Free List) & Ingestion Queue
 * ════════════════════════════════════════════════════════════════════════════════
 *  Pre-allocated memory arena with LIFO free list for zero-malloc packet
 *  ingestion.  Thread-safe FIFO ingestion queue with condvar signaling.
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"

#include <stdlib.h>
#include <string.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Object Pool
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_pool_init — Allocate a contiguous arena of `capacity` nodes and thread
 *                them all onto the LIFO free list.
 *
 * This is the ONLY malloc in the hot path's lifetime.  After this call,
 * ns_pool_acquire / ns_pool_release are O(1) pointer swaps.
 *
 * Returns 0 on success, -1 on allocation failure.
 */
int ns_pool_init(ns_object_pool *pool, size_t capacity)
{
    pool->capacity   = capacity;
    pool->free_count = capacity;
    pool->free_head  = NULL;

    /* Single contiguous allocation — cache-friendly sequential access */
    pool->arena = calloc(capacity, sizeof(ns_pool_node));
    if (!pool->arena) {
        return -1;
    }

    /* Thread every node onto the free list (index 0 at bottom, N-1 at top) */
    for (size_t i = 0; i < capacity; i++) {
        pool->arena[i].in_use = false;
        pool->arena[i].next   = pool->free_head;
        pool->free_head        = &pool->arena[i];
    }

    pthread_mutex_init(&pool->lock, NULL);

    NS_LOG_INFO("Object pool initialized: %zu nodes × %zu bytes = %zu KB",
                capacity, sizeof(ns_pool_node),
                (capacity * sizeof(ns_pool_node)) / 1024);

    return 0;
}

/*
 * ns_pool_destroy — Free the arena.  Only call at program shutdown.
 */
void ns_pool_destroy(ns_object_pool *pool)
{
    if (pool->arena) {
        free(pool->arena);
        pool->arena     = NULL;
        pool->free_head = NULL;
    }
    pthread_mutex_destroy(&pool->lock);
}

/*
 * ns_pool_acquire — Pop a node from the free list.
 *
 * Returns NULL if the pool is exhausted (back-pressure signal to the
 * capture thread to drop the frame).  O(1), mutex-guarded.
 */
ns_pool_node *ns_pool_acquire(ns_object_pool *pool)
{
    pthread_mutex_lock(&pool->lock);

    ns_pool_node *node = pool->free_head;
    if (node) {
        pool->free_head = node->next;
        pool->free_count--;

        node->next   = NULL;
        node->in_use = true;
    }

    pthread_mutex_unlock(&pool->lock);
    return node;
}

/*
 * ns_pool_release — Return a processed node to the free list.
 *
 * Clears the payload and metadata, pushes back onto the LIFO free list.
 */
void ns_pool_release(ns_object_pool *pool, ns_pool_node *node)
{
    if (!node) return;

    /* Scrub sensitive packet data before reuse */
    memset(node->raw, 0, NS_MAX_PACKET_SIZE);
    memset(&node->meta, 0, sizeof(ns_packet_meta));
    node->in_use = false;

    pthread_mutex_lock(&pool->lock);
    node->next      = pool->free_head;
    pool->free_head = node;
    pool->free_count++;
    pthread_mutex_unlock(&pool->lock);
}


/* ══════════════════════════════════════════════════════════════════════════════
 *  Ingestion Queue (FIFO, thread-safe, blocking dequeue)
 * ══════════════════════════════════════════════════════════════════════════════ */

int ns_queue_init(ns_ingestion_queue *q)
{
    q->head  = NULL;
    q->tail  = NULL;
    q->count = 0;

    pthread_mutex_init(&q->lock, NULL);
    pthread_cond_init(&q->not_empty, NULL);

    return 0;
}

void ns_queue_destroy(ns_ingestion_queue *q)
{
    /* Note: nodes are owned by the pool, not the queue.
     * We just break the linkage here. */
    q->head  = NULL;
    q->tail  = NULL;
    q->count = 0;

    pthread_mutex_destroy(&q->lock);
    pthread_cond_destroy(&q->not_empty);
}

/*
 * ns_queue_enqueue — Append a populated node to the tail.
 *
 * Called by the capture thread (producer).  Signals the consumer
 * via condvar so it can wake from a blocking dequeue.
 */
void ns_queue_enqueue(ns_ingestion_queue *q, ns_pool_node *node)
{
    node->next = NULL;

    pthread_mutex_lock(&q->lock);

    if (q->tail) {
        q->tail->next = node;
    } else {
        q->head = node;      /* Queue was empty */
    }
    q->tail = node;
    q->count++;

    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->lock);
}

/*
 * ns_queue_dequeue — Blocking dequeue from the head.
 *
 * Called by the analysis thread (consumer).  Blocks on condvar if
 * the queue is empty, then pops the head node.
 */
ns_pool_node *ns_queue_dequeue(ns_ingestion_queue *q)
{
    pthread_mutex_lock(&q->lock);

    while (q->count == 0) {
        pthread_cond_wait(&q->not_empty, &q->lock);
    }

    ns_pool_node *node = q->head;
    q->head = node->next;
    if (!q->head) {
        q->tail = NULL;
    }
    q->count--;
    node->next = NULL;

    pthread_mutex_unlock(&q->lock);
    return node;
}

/*
 * ns_queue_depth — Non-blocking read of the queue count.
 *
 * Used by the TUI to display the queue fill meter.
 * A brief lock is acceptable here since TUI reads are low-frequency.
 */
size_t ns_queue_depth(ns_ingestion_queue *q)
{
    pthread_mutex_lock(&q->lock);
    size_t depth = q->count;
    pthread_mutex_unlock(&q->lock);
    return depth;
}
