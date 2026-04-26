/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — Main Entry Point
 * ════════════════════════════════════════════════════════════════════════════════
 *
 *  Orchestrates the full IDS lifecycle:
 *    1. Parse CLI arguments (interface, blacklist file)
 *    2. Initialize all subsystems (pool → queue → sieve → ledger → net → tui →
 * pipeline)
 *    3. Run the TUI event loop (main thread)
 *    4. Graceful shutdown (reverse teardown order)
 *    5. Save forensic ledger and print exit statistics
 *
 *  Usage:  sudo ./netsieve <interface> [blacklist_file]
 *  Example: sudo ./netsieve eth0 blacklist.txt
 */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE /* usleep()                          */

#include "netsieve.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  Signal Handling
 * ══════════════════════════════════════════════════════════════════════════════
 */

static volatile sig_atomic_t g_shutdown = 0;

static void shutdown_handler(int sig) {
  (void)sig;
  g_shutdown = 1;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Usage / Banner
 * ══════════════════════════════════════════════════════════════════════════════
 */

static void print_banner(void) {
  fprintf(stderr, "\033[38;5;80m"
                  "\n"
                  "  ╔═══════════════════════════════════════════════════╗\n"
                  "  ║                                                   ║\n"
                  "  ║   ◆  N E T S I E V E                              ║\n"
                  "  ║                                                   ║\n"
                  "  ║   Real-Time Network Intrusion Detection System    ║\n"
                  "  ║   & Cryptographic Forensic Logger                 ║\n"
                  "  ║                                                   ║\n"
                  "  ╚═══════════════════════════════════════════════════╝\n"
                  "\033[0m\n");
}

static void print_usage(const char *prog) {
  fprintf(
      stderr,
      "Usage: sudo %s <interface> [blacklist_file]\n\n"
      "  interface       Network interface to sniff (e.g., eth0, lo, wlan0)\n"
      "  blacklist_file  Optional newline-delimited IP blacklist file\n\n"
      "Controls:\n"
      "  q               Quit gracefully\n"
      "  Ctrl+C          Quit gracefully\n\n",
      prog);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Sparkline Update
 * ══════════════════════════════════════════════════════════════════════════════
 */

static void update_sparkline(ns_sparkline *spark, double value) {
  spark->samples[spark->head] = value;
  spark->head = (spark->head + 1) % NS_SPARKLINE_HISTORY;
  if (spark->count < NS_SPARKLINE_HISTORY) {
    spark->count++;
  }
  if (value > spark->peak) {
    spark->peak = value;
  }
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Main
 * ══════════════════════════════════════════════════════════════════════════════
 */

int main(int argc, char *argv[]) {
  /* ── Argument Parsing ── */
  if (argc < 2) {
    print_banner();
    print_usage(argv[0]);
    return 1;
  }

  const char *iface = argv[1];
  const char *blacklist = (argc >= 3) ? argv[2] : NULL;

  print_banner();

  /* ── Signal Setup ── */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = shutdown_handler;
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

  /* ══════════════════════════════════════════════════════════
   *  Initialize Subsystems (dependency order)
   * ══════════════════════════════════════════════════════════ */

  NS_LOG_INFO("Initializing NetSieve on interface: %s", iface);

  /* 1. Object Pool */
  ns_object_pool pool;
  if (ns_pool_init(&pool, NS_POOL_CAPACITY) < 0) {
    NS_LOG_FATAL("Failed to initialize object pool");
    return 1;
  }

  /* 2. Ingestion Queue */
  ns_ingestion_queue queue;
  ns_queue_init(&queue);

  /* 3. Threat Sieve (BST) */
  ns_threat_sieve sieve;
  ns_bst_init(&sieve);

  if (blacklist) {
    int loaded = ns_bst_load_file(&sieve, blacklist);
    if (loaded < 0) {
      NS_LOG_WARN("Could not load blacklist file: %s", blacklist);
    }
  }

  /* 4. Forensic Ledger */
  ns_forensic_ledger ledger;
  if (ns_ledger_init(&ledger) < 0) {
    NS_LOG_FATAL("Failed to initialize forensic ledger");
    ns_pool_destroy(&pool);
    return 1;
  }

  /* Try to load existing ledger from disk */
  if (ns_ledger_load(&ledger, NS_LEDGER_FILE) == 0) {
    NS_LOG_INFO("Resumed from existing ledger");
  }

  /* 5. TUI Engine */
  ns_tui_engine tui;
  if (ns_tui_init(&tui) < 0) {
    NS_LOG_FATAL("Failed to initialize TUI engine");
    ns_ledger_destroy(&ledger);
    ns_pool_destroy(&pool);
    return 1;
  }

  /* 6. Network Engine */
  ns_net_engine net;
  if (ns_net_init(&net, iface, &pool, &queue) < 0) {
    NS_LOG_FATAL("Failed to initialize network engine (need root?)");
    ns_tui_destroy(&tui);
    ns_ledger_destroy(&ledger);
    ns_pool_destroy(&pool);
    return 1;
  }

  /* 7. Analysis Pipeline */
  ns_analysis_pipeline pipeline;
  ns_pipeline_init(&pipeline, &pool, &queue, &sieve, &ledger, &tui);

  /* ══════════════════════════════════════════════════════════
   *  Start Subsystems
   * ══════════════════════════════════════════════════════════ */

  int thread_count = 1; /* main thread */

  if (ns_net_start(&net) == 0)
    thread_count++;
  if (ns_pipeline_start(&pipeline) == 0)
    thread_count++;
  ns_tui_start(&tui);

  NS_LOG_INFO("All subsystems started (%d threads)", thread_count);

  /* ══════════════════════════════════════════════════════════
   *  Main Event Loop (TUI rendering + input handling)
   * ══════════════════════════════════════════════════════════ */

  uint64_t last_bytes = 0;
  struct timespec last_time;
  ns_clock_now(&last_time);

  while (!g_shutdown && tui.running) {
    /* ── Check for terminal resize ── */
    extern volatile sig_atomic_t g_resize_flag;
    if (g_resize_flag) {
      g_resize_flag = 0;
      int new_rows = 24, new_cols = 80;
      struct winsize ws;
      if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        new_rows = ws.ws_row;
        new_cols = ws.ws_col;
      }
      ns_tui_resize(&tui, new_rows, new_cols);
    }

    /* ── Non-blocking keyboard input ── */
    char ch;
    ssize_t nr = read(STDIN_FILENO, &ch, 1);
    if (nr == 1) {
      switch (ch) {
      case 'q':
      case 'Q':
        g_shutdown = 1;
        break;
      default:
        break;
      }
    }

    /* ── Update sparkline (bytes/sec) ── */
    struct timespec now;
    ns_clock_now(&now);
    double dt = ns_clock_elapsed(&last_time, &now);

    if (dt >= 1.0) {
      uint64_t delta_bytes = net.bytes_total - last_bytes;
      double bps = (double)delta_bytes / dt;
      update_sparkline(&tui.sparkline_rx, bps);

      last_bytes = net.bytes_total;
      last_time = now;
    }

    /* ── Render frame ── */
    ns_tui_render_frame(&tui, &pool, &queue, &net, &sieve, &ledger,
                        thread_count);

    /* ── Sleep to target refresh rate ── */
    usleep(NS_TUI_REFRESH_MS * 1000);
  }

  /* ══════════════════════════════════════════════════════════
   *  Graceful Shutdown (reverse order)
   * ══════════════════════════════════════════════════════════ */

  ns_tui_stop(&tui);
  ns_pipeline_stop(&pipeline);
  ns_net_stop(&net);

  /* ── Destroy TUI first to restore terminal ── */
  ns_tui_destroy(&tui);

  /* ── Save ledger to disk ── */
  ns_ledger_save(&ledger, NS_LEDGER_FILE);

  /* ── Verify chain integrity ── */
  if (ns_ledger_verify(&ledger)) {
    NS_LOG_INFO("Ledger integrity verified: %zu blocks, chain valid",
                ledger.length);
  } else {
    NS_LOG_ERROR("LEDGER INTEGRITY FAILURE — chain is corrupted!");
  }

  /* ── Print exit statistics ── */
  fprintf(stderr, "\n");
  fprintf(stderr, "\033[38;5;80m── NetSieve Session Summary "
                  "─────────────────────\033[0m\n");
  fprintf(stderr, "  Interface:        %s\n", iface);

  struct timespec end_time;
  ns_clock_now(&end_time);
  double total_sec = ns_clock_elapsed(&tui.start_time, &end_time);
  char uptime_str[16];
  ns_format_uptime(total_sec, uptime_str, sizeof(uptime_str));
  fprintf(stderr, "  Uptime:           %s\n", uptime_str);

  fprintf(stderr, "  Packets captured: %lu\n",
          (unsigned long)net.packets_captured);
  fprintf(stderr, "  Packets dropped:  %lu\n",
          (unsigned long)net.packets_dropped);
  fprintf(stderr, "  Packets analyzed: %lu\n",
          (unsigned long)pipeline.packets_analyzed);
  fprintf(stderr, "  Threats detected: %lu\n",
          (unsigned long)pipeline.threats_detected);
  fprintf(stderr, "  Ledger blocks:    %zu\n", ledger.length);

  double mb = (double)net.bytes_total / (1024.0 * 1024.0);
  fprintf(stderr, "  Total traffic:    %.2f MB\n", mb);
  fprintf(stderr,
          "\033[38;5;80m─────────────────────────────────────────────────\033["
          "0m\n\n");

  /* ── Final teardown ── */
  ns_pipeline_destroy(&pipeline);
  ns_net_destroy(&net);
  ns_ledger_destroy(&ledger);
  ns_bst_destroy(&sieve);
  ns_queue_destroy(&queue);
  ns_pool_destroy(&pool);

  return 0;
}
