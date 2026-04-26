/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — BST Threat Sieve (IP Blacklist)
 * ════════════════════════════════════════════════════════════════════════════════
 *  Arena-backed unbalanced Binary Search Tree for O(log n) IP lookups.
 *  Uses a reader-writer lock for concurrent access — lookups (reads) can
 *  proceed in parallel, inserts (writes) are exclusive.
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"

#include <stdio.h>
#include <string.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Initialization / Teardown
 * ══════════════════════════════════════════════════════════════════════════════ */

int ns_bst_init(ns_threat_sieve *sieve)
{
    memset(sieve->arena, 0, sizeof(sieve->arena));
    sieve->arena_used = 0;
    sieve->root       = NULL;
    sieve->count      = 0;

    pthread_rwlock_init(&sieve->lock, NULL);

    return 0;
}

void ns_bst_destroy(ns_threat_sieve *sieve)
{
    /* Arena is inline (stack/static), nothing to free */
    sieve->root       = NULL;
    sieve->count      = 0;
    sieve->arena_used = 0;

    pthread_rwlock_destroy(&sieve->lock);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Internal — Arena Allocation
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Allocate a new node from the arena.  Returns NULL if exhausted.
 * Caller must hold the write lock.
 */
static ns_bst_node *arena_alloc(ns_threat_sieve *sieve)
{
    if (sieve->arena_used >= NS_BST_MAX_ENTRIES) {
        return NULL;
    }
    ns_bst_node *node = &sieve->arena[sieve->arena_used++];
    node->active = true;
    return node;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Insert
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_bst_insert — Insert a malicious IPv4 address into the BST.
 *
 * Returns true on success, false if the arena is exhausted or the
 * IP is a duplicate.
 */
bool ns_bst_insert(ns_threat_sieve *sieve, uint32_t ip)
{
    pthread_rwlock_wrlock(&sieve->lock);

    ns_bst_node **cursor = &sieve->root;

    while (*cursor) {
        if (ip == (*cursor)->ip) {
            /* Duplicate — already blacklisted */
            pthread_rwlock_unlock(&sieve->lock);
            return false;
        }
        if (ip < (*cursor)->ip) {
            cursor = &(*cursor)->left;
        } else {
            cursor = &(*cursor)->right;
        }
    }

    /* Allocate from arena */
    ns_bst_node *node = arena_alloc(sieve);
    if (!node) {
        pthread_rwlock_unlock(&sieve->lock);
        NS_LOG_WARN("BST arena exhausted (%d entries)", NS_BST_MAX_ENTRIES);
        return false;
    }

    node->ip    = ip;
    node->left  = NULL;
    node->right = NULL;
    ns_ip_to_str(ip, node->ip_str);

    *cursor = node;
    sieve->count++;

    pthread_rwlock_unlock(&sieve->lock);
    return true;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Lookup
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_bst_lookup — Check if an IP is on the blacklist.
 *
 * O(log n) average, O(n) worst case (unbalanced).
 * Uses read lock — multiple lookups can proceed in parallel.
 */
bool ns_bst_lookup(ns_threat_sieve *sieve, uint32_t ip)
{
    pthread_rwlock_rdlock(&sieve->lock);

    const ns_bst_node *cursor = sieve->root;

    while (cursor) {
        if (ip == cursor->ip) {
            pthread_rwlock_unlock(&sieve->lock);
            return true;
        }
        if (ip < cursor->ip) {
            cursor = cursor->left;
        } else {
            cursor = cursor->right;
        }
    }

    pthread_rwlock_unlock(&sieve->lock);
    return false;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Bulk Load from File
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_bst_load_file — Read a newline-delimited file of IPv4 addresses and
 *                    insert each into the BST.
 *
 * Lines starting with '#' are treated as comments and skipped.
 * Empty lines are skipped.
 *
 * Returns the number of successfully inserted entries, or -1 on file error.
 */
int ns_bst_load_file(ns_threat_sieve *sieve, const char *filepath)
{
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        NS_LOG_ERROR("Failed to open blacklist file: %s", filepath);
        return -1;
    }

    char line[256];
    int  loaded = 0;

    while (fgets(line, sizeof(line), fp)) {
        /* Strip trailing newline */
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }

        /* Skip empty lines and comments */
        if (len == 0 || line[0] == '#') continue;

        uint32_t ip = ns_str_to_ip(line);
        if (ip == 0) {
            NS_LOG_WARN("Invalid IP in blacklist: %s", line);
            continue;
        }

        if (ns_bst_insert(sieve, ip)) {
            loaded++;
        }
    }

    fclose(fp);

    NS_LOG_INFO("Loaded %d IPs from blacklist: %s", loaded, filepath);
    return loaded;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Count
 * ══════════════════════════════════════════════════════════════════════════════ */

size_t ns_bst_count(const ns_threat_sieve *sieve)
{
    return sieve->count;
}
