/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Real-Time Network Intrusion Detection & Cryptographic Forensic Logger
 * ════════════════════════════════════════════════════════════════════════════════
 *
 *  FILE:       netsieve.h
 *  PURPOSE:    Master header — struct definitions, constants, and function
 *              prototypes for every subsystem: Object Pool, Ingestion Queue,
 *              Protocol Dissector Stack, BST Threat Sieve, Immutable Ledger,
 *              Network Engine, and TUI Renderer.
 *
 *  STANDARD:   C11 / POSIX.1-2008
 *  DEPS:       Zero external libraries.  Only POSIX system headers.
 *
 *  BUILD:      gcc -std=c11 -Wall -Wextra -pedantic -O2 -g -pthread
 *
 *  AUTHOR:     NetSieve Contributors
 *  LICENSE:    MIT
 * ════════════════════════════════════════════════════════════════════════════════
 */

#ifndef NETSIEVE_H
#define NETSIEVE_H

/* ──────────────────────── POSIX Feature Test Macros ─────────────────────── */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L     /* POSIX.1-2008: rwlocks, clock_gettime  */
#endif

/* ──────────────────────────── Standard Headers ──────────────────────────── */

#include <stdint.h>       /* Fixed-width integer types                       */
#include <stddef.h>       /* size_t, NULL                                    */
#include <stdbool.h>      /* bool, true, false                               */
#include <time.h>         /* struct timespec, clock_gettime                  */
#include <pthread.h>      /* pthread_t, pthread_mutex_t, pthread_cond_t      */
#include <termios.h>      /* struct termios — raw terminal mode              */

/* ──────────────────────────── Global Constants ──────────────────────────── */

/*
 * PACKET CAPTURE
 * MAX_PACKET_SIZE  — Ethernet MTU + headroom for jumbo frames / VLAN tags.
 * POOL_CAPACITY    — Number of pre-allocated nodes in each Object Pool.
 *                    Sized to absorb traffic bursts without malloc().
 */
#define NS_MAX_PACKET_SIZE      2048
#define NS_POOL_CAPACITY        4096

/*
 * PROTOCOL DISSECTOR
 * Maximum parse depth (Ethernet → IP → TCP/UDP → Payload).
 */
#define NS_MAX_LAYER_DEPTH      8

/*
 * SHA-256 CONSTANTS
 * Digest length in bytes and hex-string length (+ null terminator).
 */
#define NS_SHA256_BLOCK_SIZE    64
#define NS_SHA256_DIGEST_SIZE   32
#define NS_SHA256_HEX_SIZE      65      /* 64 hex chars + '\0'               */

/*
 * TUI RENDERING
 * Refresh interval for the TUI event loop (in milliseconds).
 * History depth for throughput sparkline graphs.
 */
#define NS_TUI_REFRESH_MS       100
#define NS_SPARKLINE_HISTORY    64

/*
 * LEDGER PERSISTENCE
 * Default binary file for the immutable forensic chain.
 */
#define NS_LEDGER_FILE          "ledger.dat"

/*
 * BST THREAT SIEVE
 * Maximum length of a human-readable IP string (IPv4).
 */
#define NS_IP_STR_MAX           16      /* "255.255.255.255\0"               */


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 1 — SHA-256 (Pure C Implementation)
 * ════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_sha256_ctx — Incremental SHA-256 hashing context.
 *
 * Maintains intermediate state so data can be fed in arbitrary chunks
 * before finalization.  Eliminates the need for any OpenSSL / libcrypto dep.
 */
typedef struct {
    uint32_t    state[8];                   /* Intermediate hash state (H0–H7) */
    uint64_t    bitcount;                   /* Total bits processed            */
    uint8_t     buffer[NS_SHA256_BLOCK_SIZE]; /* Partial block accumulator     */
} ns_sha256_ctx;

/* ── SHA-256 API ──────────────────────────────────────────────────────────── */

void ns_sha256_init   (ns_sha256_ctx *ctx);
void ns_sha256_update (ns_sha256_ctx *ctx, const uint8_t *data, size_t len);
void ns_sha256_final  (ns_sha256_ctx *ctx, uint8_t digest[NS_SHA256_DIGEST_SIZE]);

/*  Convenience — hash a contiguous buffer in one shot.                      */
void ns_sha256_digest (const uint8_t *data, size_t len,
                       uint8_t digest[NS_SHA256_DIGEST_SIZE]);

/*  Format a raw digest as a lowercase hex string.                           */
void ns_sha256_to_hex (const uint8_t digest[NS_SHA256_DIGEST_SIZE],
                       char hex_out[NS_SHA256_HEX_SIZE]);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 2 — Object Pool (Free List) & Ingestion Queue
 * ════════════════════════════════════════════════════════════════════════════
 *
 *  DESIGN RATIONALE
 *  ────────────────
 *  To satisfy the hard constraint of ZERO runtime malloc/free during live
 *  packet ingestion, every node that will ever be needed is allocated once
 *  at startup into a contiguous arena (ns_pool_arena).
 *
 *  Free nodes live on the Free List (LIFO singly linked list).
 *  Active nodes are threaded onto the Ingestion Queue (FIFO singly linked).
 *
 *           ┌─────────┐   ┌─────────┐   ┌─────────┐
 *  FREE  →  │  node_0  │ → │  node_1  │ → │  node_2  │ → NULL
 *           └─────────┘   └─────────┘   └─────────┘
 *
 *           ┌─────────┐   ┌─────────┐
 *  QUEUE →  │  pkt_A   │ → │  pkt_B   │ → NULL
 *   head    └─────────┘   └─────────┘    tail ↑
 */

/* ── Packet Metadata ─────────────────────────────────────────────────────── */

typedef struct {
    struct timespec     timestamp;          /* Kernel-precision capture time  */
    uint32_t            src_ip;             /* Source IPv4 (network order)    */
    uint32_t            dst_ip;             /* Destination IPv4              */
    uint16_t            src_port;           /* Source port (host order)       */
    uint16_t            dst_port;           /* Destination port              */
    uint8_t             protocol;           /* IP protocol number (6=TCP, 17=UDP) */
    uint16_t            packet_len;         /* Actual captured length        */
    bool                is_threat;          /* Flagged by BST sieve?         */
} ns_packet_meta;

/* ── Pool Node (Singly Linked List element) ──────────────────────────────── */

typedef struct ns_pool_node {
    struct ns_pool_node  *next;             /* Free-list or queue linkage     */

    /* ── Payload ── */
    uint8_t               raw[NS_MAX_PACKET_SIZE]; /* Raw Ethernet frame     */
    ns_packet_meta        meta;             /* Parsed metadata cache         */

    /* ── Housekeeping ── */
    bool                  in_use;           /* true = active queue, false = free */
} ns_pool_node;

/* ── Object Pool (arena + free list head) ────────────────────────────────── */

typedef struct {
    ns_pool_node    *arena;                 /* Contiguous allocation block    */
    ns_pool_node    *free_head;             /* LIFO free list                */
    size_t           capacity;              /* Total pre-allocated nodes      */
    size_t           free_count;            /* Nodes currently on free list   */

    pthread_mutex_t  lock;                  /* Guards free_head, free_count   */
} ns_object_pool;

/* ── Ingestion Queue (FIFO, thread-safe) ─────────────────────────────────── */

typedef struct {
    ns_pool_node      *head;                /* Dequeue from head             */
    ns_pool_node      *tail;                /* Enqueue at tail               */
    size_t             count;               /* Active elements               */

    pthread_mutex_t    lock;                /* Guards queue state             */
    pthread_cond_t     not_empty;           /* Signal consumer on enqueue    */
} ns_ingestion_queue;

/* ── Object Pool API ─────────────────────────────────────────────────────── */

/*  Allocates the arena and threads every node onto the free list.           */
int  ns_pool_init    (ns_object_pool *pool, size_t capacity);

/*  Tears down the arena (only call at program shutdown).                    */
void ns_pool_destroy (ns_object_pool *pool);

/*  Pop a free node.  Returns NULL if pool is exhausted (back-pressure).     */
ns_pool_node *ns_pool_acquire (ns_object_pool *pool);

/*  Return a processed node to the free list.                                */
void ns_pool_release (ns_object_pool *pool, ns_pool_node *node);

/* ── Ingestion Queue API ─────────────────────────────────────────────────── */

int  ns_queue_init    (ns_ingestion_queue *q);
void ns_queue_destroy (ns_ingestion_queue *q);

/*  Enqueue a populated node (producer / capture thread).                    */
void ns_queue_enqueue (ns_ingestion_queue *q, ns_pool_node *node);

/*  Blocking dequeue (consumer / analysis thread).  Waits on condvar.        */
ns_pool_node *ns_queue_dequeue (ns_ingestion_queue *q);

/*  Non-blocking peek at queue depth (for TUI meters).                       */
size_t ns_queue_depth (ns_ingestion_queue *q);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 3 — Protocol Dissector Stack
 * ════════════════════════════════════════════════════════════════════════════
 *
 *  A LIFO stack of parsed protocol layers, backed by its own small Object
 *  Pool so allocation is O(1) with zero malloc.
 *
 *  Usage:  Push layers as they are parsed (Ethernet → IP → TCP).
 *          Pop layers to validate checksums and reconstruct headers.
 *
 *           TOP
 *           ┌───────────┐
 *           │   TCP      │   ← push last, pop first
 *           ├───────────┤
 *           │   IPv4     │
 *           ├───────────┤
 *           │  Ethernet  │
 *           └───────────┘
 */

/* ── Protocol Layer Identifiers ──────────────────────────────────────────── */

typedef enum {
    NS_LAYER_ETHERNET = 0,
    NS_LAYER_IPV4,
    NS_LAYER_IPV6,
    NS_LAYER_TCP,
    NS_LAYER_UDP,
    NS_LAYER_ICMP,
    NS_LAYER_ARP,
    NS_LAYER_PAYLOAD,
    NS_LAYER_UNKNOWN
} ns_layer_type;

/* ── Dissected Layer Data ────────────────────────────────────────────────── */

typedef struct {
    ns_layer_type       type;               /* Which protocol this layer is  */
    const uint8_t      *header_start;       /* Pointer into raw packet buf   */
    uint16_t            header_len;         /* Length of this layer's header  */
    uint16_t            payload_len;        /* Length of payload following    */
    uint16_t            checksum_expected;  /* Parsed from header            */
    uint16_t            checksum_computed;  /* Calculated over raw bytes     */
    bool                checksum_valid;     /* computed == expected           */
} ns_layer_data;

/* ── Stack Node (pooled) ─────────────────────────────────────────────────── */

typedef struct ns_stack_node {
    struct ns_stack_node *next;             /* Stack linkage (toward bottom)  */
    ns_layer_data         layer;            /* Dissected layer info           */
} ns_stack_node;

/* ── Stack Node Pool (small, per-packet lifetime) ────────────────────────── */

typedef struct {
    ns_stack_node   nodes[NS_MAX_LAYER_DEPTH];  /* Static inline pool        */
    ns_stack_node  *free_head;                   /* Free list within pool     */
    size_t          free_count;
} ns_stack_pool;

/* ── Protocol Dissector Stack ────────────────────────────────────────────── */

typedef struct {
    ns_stack_node  *top;                    /* Top of the stack              */
    size_t          depth;                  /* Current stack depth           */
    ns_stack_pool   pool;                   /* Inline node pool              */
} ns_dissector_stack;

/* ── Dissector Stack API ─────────────────────────────────────────────────── */

void ns_stack_init    (ns_dissector_stack *stack);
void ns_stack_reset   (ns_dissector_stack *stack);   /* Return all to pool   */

/*  Push a parsed layer.  Returns false if pool exhausted.                   */
bool ns_stack_push    (ns_dissector_stack *stack, const ns_layer_data *layer);

/*  Pop the top layer into *out.  Returns false if stack is empty.           */
bool ns_stack_pop     (ns_dissector_stack *stack, ns_layer_data *out);

/*  Peek at top without removing.                                            */
const ns_layer_data *ns_stack_peek (const ns_dissector_stack *stack);

/*  Full protocol dissection entry point.                                    */
int  ns_dissect_packet (const uint8_t *raw, uint16_t len,
                        ns_dissector_stack *stack, ns_packet_meta *meta);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 4 — BST Threat Sieve (IP Blacklist)
 * ════════════════════════════════════════════════════════════════════════════
 *
 *  An unbalanced Binary Search Tree keyed on uint32_t IPv4 addresses.
 *  Nodes are pre-allocated in an arena to avoid malloc during lookups.
 *
 *  Future enhancement: AVL / Red-Black balancing for worst-case O(log n).
 *
 *                    ┌──────────┐
 *                    │ 10.0.1.5 │
 *                    └────┬─────┘
 *               ┌─────────┴──────────┐
 *          ┌────┴─────┐        ┌─────┴────┐
 *          │ 10.0.0.3 │        │ 10.0.2.9 │
 *          └──────────┘        └──────────┘
 */

#define NS_BST_MAX_ENTRIES      8192

/* ── BST Node ────────────────────────────────────────────────────────────── */

typedef struct ns_bst_node {
    uint32_t              ip;               /* IPv4 in host byte order       */
    char                  ip_str[NS_IP_STR_MAX]; /* Human-readable cache     */
    struct ns_bst_node   *left;
    struct ns_bst_node   *right;
    bool                  active;           /* Arena slot occupied?           */
} ns_bst_node;

/* ── BST Threat Sieve ────────────────────────────────────────────────────── */

typedef struct {
    ns_bst_node    arena[NS_BST_MAX_ENTRIES]; /* Pre-allocated node pool     */
    size_t         arena_used;                /* Next free slot index         */
    ns_bst_node   *root;                      /* Tree root                   */
    size_t         count;                     /* Active entries               */

    pthread_rwlock_t  lock;                   /* Read-heavy: rwlock optimal   */
} ns_threat_sieve;

/* ── BST API ─────────────────────────────────────────────────────────────── */

int   ns_bst_init     (ns_threat_sieve *sieve);
void  ns_bst_destroy  (ns_threat_sieve *sieve);

/*  Insert a malicious IP.  Returns false if arena exhausted or duplicate.   */
bool  ns_bst_insert   (ns_threat_sieve *sieve, uint32_t ip);

/*  Lookup — O(log n) average.  Thread-safe (read lock).                     */
bool  ns_bst_lookup   (ns_threat_sieve *sieve, uint32_t ip);

/*  Bulk-load from a newline-delimited plaintext file of IPs.                */
int   ns_bst_load_file(ns_threat_sieve *sieve, const char *filepath);

/*  Return current blacklist size (for TUI display).                         */
size_t ns_bst_count   (const ns_threat_sieve *sieve);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 5 — Immutable Forensic Ledger (Cryptographic Singly Linked List)
 * ════════════════════════════════════════════════════════════════════════════
 *
 *  Chain-of-custody log for malicious packets.  Each block stores:
 *    • Raw packet payload (or truncated snapshot)
 *    • Packet metadata
 *    • SHA-256 hash of the PREVIOUS block (genesis block has zeroed hash)
 *    • SHA-256 hash of THIS block (computed over all above fields)
 *
 *  The chain is append-only and serialized to `ledger.dat` via binary I/O.
 *
 *   GENESIS                 BLOCK 1                  BLOCK 2
 *  ┌──────────────┐   ┌──────────────────┐   ┌──────────────────┐
 *  │ prev: 0x000… │ → │ prev: hash(GEN)  │ → │ prev: hash(BLK1) │ → …
 *  │ data: first  │   │ data: payload    │   │ data: payload    │
 *  │ hash: H(blk) │   │ hash: H(blk)    │   │ hash: H(blk)    │
 *  └──────────────┘   └──────────────────┘   └──────────────────┘
 */

#define NS_LEDGER_PAYLOAD_MAX   512     /* Max stored payload per block      */

/* ── Ledger Block ────────────────────────────────────────────────────────── */

typedef struct ns_ledger_block {
    /* ── Chain linkage ── */
    struct ns_ledger_block  *next;

    /* ── Hashes ── */
    uint8_t     prev_hash[NS_SHA256_DIGEST_SIZE];   /* Hash of previous blk  */
    uint8_t     self_hash[NS_SHA256_DIGEST_SIZE];   /* Hash of this block    */

    /* ── Block index ── */
    uint64_t    index;                              /* Monotonic block number */

    /* ── Timestamp ── */
    struct timespec  timestamp;                     /* When block was forged  */

    /* ── Packet evidence ── */
    ns_packet_meta   meta;                          /* Parsed packet metadata*/
    uint8_t          payload[NS_LEDGER_PAYLOAD_MAX];/* Raw payload snapshot  */
    uint16_t         payload_len;                   /* Actual payload length  */
} ns_ledger_block;

/* ── Ledger Chain ────────────────────────────────────────────────────────── */

typedef struct {
    ns_ledger_block  *genesis;              /* First block in the chain      */
    ns_ledger_block  *tail;                 /* Latest block (fast append)    */
    size_t            length;               /* Total blocks in chain         */

    pthread_mutex_t   lock;                 /* Guards append + serialization */
} ns_forensic_ledger;

/* ── Ledger API ──────────────────────────────────────────────────────────── */

int   ns_ledger_init     (ns_forensic_ledger *ledger);
void  ns_ledger_destroy  (ns_forensic_ledger *ledger);

/*  Commit a malicious packet as a new block.  Computes hashes internally.   */
int   ns_ledger_commit   (ns_forensic_ledger *ledger,
                          const ns_packet_meta *meta,
                          const uint8_t *payload, uint16_t payload_len);

/*  Verify the entire chain's integrity (all hashes link correctly).         */
bool  ns_ledger_verify   (const ns_forensic_ledger *ledger);

/*  Serialize the full chain to a binary file.                               */
int   ns_ledger_save     (const ns_forensic_ledger *ledger, const char *path);

/*  Deserialize a chain from a binary file (startup recovery).               */
int   ns_ledger_load     (ns_forensic_ledger *ledger, const char *path);

/*  Retrieve the latest block (for TUI Ledger Explorer pane).                */
const ns_ledger_block *ns_ledger_latest (const ns_forensic_ledger *ledger);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 6 — Network Engine (AF_PACKET Raw Socket Capture)
 * ════════════════════════════════════════════════════════════════════════════ */

#define NS_IFACE_NAME_MAX       16      /* e.g. "eth0\0"                     */

/* ── Engine State ────────────────────────────────────────────────────────── */

typedef struct {
    int                  sock_fd;           /* AF_PACKET raw socket fd        */
    char                 iface[NS_IFACE_NAME_MAX]; /* Bound NIC name         */
    bool                 running;           /* Capture loop active flag       */

    /* Worker thread */
    pthread_t            capture_thread;    /* Async packet ingestion thread  */

    /* Shared resources (not owned, just referenced) */
    ns_object_pool      *pool;
    ns_ingestion_queue  *queue;

    /* Statistics */
    uint64_t             packets_captured;
    uint64_t             packets_dropped;   /* Pool exhaustion drops          */
    uint64_t             bytes_total;
} ns_net_engine;

/* ── Network Engine API ──────────────────────────────────────────────────── */

int   ns_net_init        (ns_net_engine *engine, const char *iface,
                          ns_object_pool *pool, ns_ingestion_queue *queue);
void  ns_net_destroy     (ns_net_engine *engine);

/*  Start the capture thread.  Non-blocking — returns immediately.           */
int   ns_net_start       (ns_net_engine *engine);

/*  Signal the capture thread to stop and join it.                           */
void  ns_net_stop        (ns_net_engine *engine);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 7 — TUI Engine (Raw Terminal ANSI Renderer)
 * ════════════════════════════════════════════════════════════════════════════
 *
 *  RENDERING ARCHITECTURE
 *  ──────────────────────
 *  Double-buffered:  Two character cell buffers.  The renderer writes to the
 *  back buffer, then diffs against the front buffer and emits ANSI escape
 *  sequences ONLY for cells that changed.  This eliminates flicker on high-
 *  frequency redraws.
 *
 *  ┌────────────────────────────────────────────────────────────────┐
 *  │  ╭── Dashboard ───────────────────╮╭── Threat Feed ──────────╮│
 *  │  │ Throughput: ▂▃▅▆▇█▇▅▃▂        ││ ▪ 10.0.1.5:443 → DROP  ││
 *  │  │ Pool: [████████░░░] 72%        ││ ▪ 192.168.0.1 → DROP   ││
 *  │  │ Queue: [██░░░░░░░░] 18%        ││ ▪ ...                  ││
 *  │  ╰────────────────────────────────╯╰─────────────────────────╯│
 *  │  ╭── Ledger Explorer (latest block) ─────────────────────────╮│
 *  │  │ BLK #42  SHA-256: a4f3c9…                                ││
 *  │  │ 00000000  48 65 6c 6c 6f 20  Hello                       ││
 *  │  ╰───────────────────────────────────────────────────────────╯│
 *  │  ─ eth0 │ Uptime: 00:12:34 │ Threads: 3 │ Pkts: 14,209 ─────│
 *  └────────────────────────────────────────────────────────────────┘
 */

/* ── ANSI Color Palette ──────────────────────────────────────────────────── */

typedef enum {
    NS_COLOR_RESET = 0,
    NS_COLOR_FG_BLACK,
    NS_COLOR_FG_RED,
    NS_COLOR_FG_GREEN,
    NS_COLOR_FG_YELLOW,
    NS_COLOR_FG_BLUE,
    NS_COLOR_FG_MAGENTA,
    NS_COLOR_FG_CYAN,
    NS_COLOR_FG_WHITE,
    NS_COLOR_FG_BRIGHT_RED,
    NS_COLOR_FG_BRIGHT_GREEN,
    NS_COLOR_FG_BRIGHT_CYAN,
    NS_COLOR_FG_BRIGHT_WHITE,
    NS_COLOR_FG_GRAY,

    NS_COLOR_BG_BLACK,
    NS_COLOR_BG_DARK,           /* 256-color: deep charcoal                  */
    NS_COLOR_BG_HIGHLIGHT,      /* 256-color: subtle row highlight           */

    NS_COLOR_BOLD,
    NS_COLOR_DIM,
    NS_COLOR_UNDERLINE,

    NS_COLOR_COUNT              /* Sentinel — total entries                   */
} ns_color;

/* ── Character Cell (one screen position) ────────────────────────────────── */

typedef struct {
    char        ch[5];              /* UTF-8 character (up to 4 bytes + NUL) */
    ns_color    fg;                 /* Foreground attribute                  */
    ns_color    bg;                 /* Background attribute                  */
    bool        bold;
    bool        dim;
} ns_cell;

/* ── Screen Buffer ───────────────────────────────────────────────────────── */

typedef struct {
    ns_cell    *cells;              /* rows × cols flat array                */
    int         rows;
    int         cols;
} ns_screen_buffer;

/* ── Pane Geometry ───────────────────────────────────────────────────────── */

typedef struct {
    int         x, y;               /* Top-left corner (0-indexed)          */
    int         w, h;               /* Width and height in cells            */
} ns_pane_rect;

/* ── Throughput Sparkline Ring Buffer ────────────────────────────────────── */

typedef struct {
    double      samples[NS_SPARKLINE_HISTORY];
    int         head;               /* Write cursor                         */
    int         count;              /* Samples stored (≤ SPARKLINE_HISTORY) */
    double      peak;               /* All-time maximum for scaling         */
} ns_sparkline;

/* ── Threat Feed Entry (circular display buffer) ─────────────────────────── */

#define NS_THREAT_FEED_MAX      128

typedef struct {
    char        src_ip[NS_IP_STR_MAX];
    char        dst_ip[NS_IP_STR_MAX];
    uint16_t    src_port;
    uint16_t    dst_port;
    uint8_t     protocol;
    struct timespec timestamp;
} ns_threat_entry;

typedef struct {
    ns_threat_entry entries[NS_THREAT_FEED_MAX];
    int             head;           /* Oldest entry index                    */
    int             count;          /* Entries stored                        */
    int             scroll_offset;  /* User scroll position                 */
} ns_threat_feed;

/* ── TUI Engine (top-level renderer state) ───────────────────────────────── */

typedef struct {
    /* ── Terminal state ── */
    struct termios  original_termios;       /* Saved for cleanup/restore     */
    bool            raw_mode_active;

    /* ── Double buffer ── */
    ns_screen_buffer    front;              /* Currently displayed            */
    ns_screen_buffer    back;               /* Being composed                */

    /* ── Pane geometry (recalculated on SIGWINCH) ── */
    ns_pane_rect    pane_dashboard;
    ns_pane_rect    pane_threat;
    ns_pane_rect    pane_ledger;
    ns_pane_rect    pane_status;

    /* ── Pane data sources ── */
    ns_sparkline    sparkline_rx;           /* Received bytes/sec            */
    ns_sparkline    sparkline_tx;           /* Transmitted bytes/sec         */
    ns_threat_feed  threat_feed;            /* Scrollable threat entries     */

    /* ── Timing ── */
    struct timespec start_time;             /* For uptime calculation        */
    bool            needs_full_redraw;      /* Force after resize            */

    /* ── Lifecycle ── */
    bool            running;                /* TUI event loop active         */
    pthread_t       render_thread;          /* Dedicated render thread       */
} ns_tui_engine;

/* ── TUI Engine API ──────────────────────────────────────────────────────── */

/*  Initialize the TUI: enter raw mode, allocate buffers, compute layout.    */
int   ns_tui_init       (ns_tui_engine *tui);

/*  Restore terminal and free buffers.                                       */
void  ns_tui_destroy    (ns_tui_engine *tui);

/*  Start the render loop on its own thread.                                 */
int   ns_tui_start      (ns_tui_engine *tui);

/*  Signal the render loop to stop and join.                                 */
void  ns_tui_stop       (ns_tui_engine *tui);

/*  Recalculate pane layout (called on SIGWINCH).                            */
void  ns_tui_resize     (ns_tui_engine *tui, int new_rows, int new_cols);

/* ── TUI Drawing Primitives ──────────────────────────────────────────────── */

/*  Emit the ANSI escape code for a given ns_color.                          */
const char *ns_tui_color_code (ns_color color);

/*  Write a UTF-8 string into the back buffer at (row, col) with colors.     */
void  ns_tui_draw_text  (ns_tui_engine *tui, int row, int col,
                         ns_color fg, ns_color bg, bool bold,
                         const char *fmt, ...)
    __attribute__((format(printf, 7, 8)));

/*  Draw a rounded box border: ╭─╮│╰─╯                                      */
void  ns_tui_draw_box   (ns_tui_engine *tui, const ns_pane_rect *rect,
                         ns_color border_color, const char *title);

/*  Render a horizontal bar meter: [████████░░░] with label and percentage.  */
void  ns_tui_draw_meter (ns_tui_engine *tui, int row, int col, int width,
                         double fraction, ns_color fill_color,
                         const char *label);

/*  Render a sparkline graph using block characters ▁▂▃▄▅▆▇█.               */
void  ns_tui_draw_sparkline (ns_tui_engine *tui, int row, int col, int width,
                             const ns_sparkline *data, ns_color color);

/*  Format and display a hex dump of raw bytes in the ledger pane.           */
void  ns_tui_draw_hexdump   (ns_tui_engine *tui, int row, int col,
                             int width, int max_rows,
                             const uint8_t *data, size_t len);

/*  Diff front vs back buffer and emit minimal ANSI updates to stdout.       */
void  ns_tui_flush      (ns_tui_engine *tui);

/*  Clear the back buffer (fill with spaces + default colors).               */
void  ns_tui_clear_back (ns_tui_engine *tui);


/* ── TUI Pane Renderers (high-level, called each frame) ──────────────────── */

void  ns_tui_render_dashboard   (ns_tui_engine *tui,
                                 const ns_object_pool *pool,
                                 const ns_ingestion_queue *queue,
                                 const ns_net_engine *engine);

void  ns_tui_render_threat_feed (ns_tui_engine *tui,
                                 const ns_threat_sieve *sieve);

void  ns_tui_render_ledger      (ns_tui_engine *tui,
                                 const ns_forensic_ledger *ledger);

void  ns_tui_render_status_bar  (ns_tui_engine *tui,
                                 const ns_net_engine *engine,
                                 int thread_count);

/*  Master frame render — calls all pane renderers, then flushes.            */
void  ns_tui_render_frame       (ns_tui_engine *tui,
                                 const ns_object_pool *pool,
                                 const ns_ingestion_queue *queue,
                                 const ns_net_engine *engine,
                                 const ns_threat_sieve *sieve,
                                 const ns_forensic_ledger *ledger,
                                 int thread_count);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 8 — Analysis Pipeline (Orchestrator)
 * ════════════════════════════════════════════════════════════════════════════
 *
 *  The analysis pipeline is the consumer thread that:
 *    1. Dequeues packets from the ingestion queue
 *    2. Dissects protocol layers via the stack
 *    3. Checks source/dest IPs against the BST threat sieve
 *    4. Commits flagged packets to the immutable forensic ledger
 *    5. Returns the pool node to the free list
 */

typedef struct {
    /* References to shared subsystems (not owned) */
    ns_object_pool       *pool;
    ns_ingestion_queue   *queue;
    ns_threat_sieve      *sieve;
    ns_forensic_ledger   *ledger;
    ns_tui_engine        *tui;

    /* Worker state */
    pthread_t             worker_thread;
    bool                  running;

    /* Statistics */
    uint64_t              packets_analyzed;
    uint64_t              threats_detected;
} ns_analysis_pipeline;

/* ── Pipeline API ────────────────────────────────────────────────────────── */

int   ns_pipeline_init   (ns_analysis_pipeline *pipe,
                          ns_object_pool *pool,
                          ns_ingestion_queue *queue,
                          ns_threat_sieve *sieve,
                          ns_forensic_ledger *ledger,
                          ns_tui_engine *tui);

void  ns_pipeline_destroy(ns_analysis_pipeline *pipe);

int   ns_pipeline_start  (ns_analysis_pipeline *pipe);
void  ns_pipeline_stop   (ns_analysis_pipeline *pipe);


/* ════════════════════════════════════════════════════════════════════════════
 *  SECTION 9 — Utility Helpers
 * ════════════════════════════════════════════════════════════════════════════ */

/*  Convert a 32-bit IPv4 address (host order) to dotted-quad string.        */
void  ns_ip_to_str   (uint32_t ip, char out[NS_IP_STR_MAX]);

/*  Convert a dotted-quad string to a 32-bit IPv4 (host order).              */
uint32_t ns_str_to_ip(const char *str);

/*  Monotonic clock wrapper (CLOCK_MONOTONIC).                               */
void  ns_clock_now   (struct timespec *ts);

/*  Elapsed seconds between two timespecs.                                   */
double ns_clock_elapsed (const struct timespec *start,
                         const struct timespec *end);

/*  Format seconds into HH:MM:SS string.                                     */
void  ns_format_uptime (double seconds, char *buf, size_t buf_size);

/*  Thread-safe logging to stderr (timestamped, colored severity).           */
void  ns_log (const char *level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

#define NS_LOG_INFO(...)   ns_log("INFO",  __VA_ARGS__)
#define NS_LOG_WARN(...)   ns_log("WARN",  __VA_ARGS__)
#define NS_LOG_ERROR(...)  ns_log("ERROR", __VA_ARGS__)
#define NS_LOG_FATAL(...)  ns_log("FATAL", __VA_ARGS__)


#endif /* NETSIEVE_H */
