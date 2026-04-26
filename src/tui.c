/*
 * ════════════════════════════════════════════════════════════════════════════════
 *  NetSieve — TUI Engine (Raw Terminal ANSI Renderer)
 * ════════════════════════════════════════════════════════════════════════════════
 *
 *  Double-buffered character cell renderer with:
 *    • Raw terminal mode via termios
 *    • SIGWINCH-aware dynamic resizing
 *    • Diff-based flushing — only changed cells emit ANSI sequences
 *    • UTF-8 box-drawing with rounded corners
 *    • Sparkline graphs, capacity meters, hex dumps
 *
 *  Color palette: Deep monochromatic "Soul Society" aesthetic with
 *  striking cyan, red, and green accents on 256-color terminals.
 */

#define _POSIX_C_SOURCE 200809L

#include "netsieve.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ioctl.h>

/* ══════════════════════════════════════════════════════════════════════════════
 *  ANSI Escape Sequences
 * ══════════════════════════════════════════════════════════════════════════════ */

#define ANSI_CLEAR          "\033[2J"
#define ANSI_HOME           "\033[H"
#define ANSI_HIDE_CURSOR    "\033[?25l"
#define ANSI_SHOW_CURSOR    "\033[?25h"
#define ANSI_RESET          "\033[0m"
#define ANSI_BOLD           "\033[1m"
#define ANSI_DIM            "\033[2m"
#define ANSI_UNDERLINE      "\033[4m"
#define ANSI_ALT_SCREEN_ON  "\033[?1049h"
#define ANSI_ALT_SCREEN_OFF "\033[?1049l"

/* ── Sparkline block characters (scaled 0–7) ─────────────────────────────── */
static const char *SPARK_CHARS[] = {
    " ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"
};

/* ── Box-drawing characters (rounded) ────────────────────────────────────── */
#define BOX_TL  "╭"
#define BOX_TR  "╮"
#define BOX_BL  "╰"
#define BOX_BR  "╯"
#define BOX_H   "─"
#define BOX_V   "│"

/* ── Meter characters ────────────────────────────────────────────────────── */
#define METER_FULL  "█"
#define METER_EMPTY "░"

/* ══════════════════════════════════════════════════════════════════════════════
 *  Color System
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_tui_color_code — Map ns_color enum to ANSI escape string.
 *
 * Uses 256-color mode for the deep charcoal backgrounds and accent colors
 * that define the "Soul Society" aesthetic.
 */
const char *ns_tui_color_code(ns_color color)
{
    switch (color) {
    case NS_COLOR_RESET:         return "\033[0m";
    case NS_COLOR_FG_BLACK:      return "\033[30m";
    case NS_COLOR_FG_RED:        return "\033[31m";
    case NS_COLOR_FG_GREEN:      return "\033[32m";
    case NS_COLOR_FG_YELLOW:     return "\033[33m";
    case NS_COLOR_FG_BLUE:       return "\033[34m";
    case NS_COLOR_FG_MAGENTA:    return "\033[35m";
    case NS_COLOR_FG_CYAN:       return "\033[36m";
    case NS_COLOR_FG_WHITE:      return "\033[37m";
    case NS_COLOR_FG_BRIGHT_RED:   return "\033[38;5;203m";
    case NS_COLOR_FG_BRIGHT_GREEN: return "\033[38;5;114m";
    case NS_COLOR_FG_BRIGHT_CYAN:  return "\033[38;5;80m";
    case NS_COLOR_FG_BRIGHT_WHITE: return "\033[97m";
    case NS_COLOR_FG_GRAY:        return "\033[38;5;245m";
    case NS_COLOR_BG_BLACK:      return "\033[40m";
    case NS_COLOR_BG_DARK:       return "\033[48;5;234m";
    case NS_COLOR_BG_HIGHLIGHT:  return "\033[48;5;236m";
    case NS_COLOR_BOLD:          return "\033[1m";
    case NS_COLOR_DIM:           return "\033[2m";
    case NS_COLOR_UNDERLINE:     return "\033[4m";
    default:                     return "";
    }
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Global State (for SIGWINCH handler)
 * ══════════════════════════════════════════════════════════════════════════════ */

volatile sig_atomic_t g_resize_flag = 0;
static ns_tui_engine        *g_tui_ref     = NULL;

static void sigwinch_handler(int sig)
{
    (void)sig;
    g_resize_flag = 1;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Terminal Size Detection
 * ══════════════════════════════════════════════════════════════════════════════ */

static void get_terminal_size(int *rows, int *cols)
{
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        *rows = ws.ws_row;
        *cols = ws.ws_col;
    } else {
        *rows = 24;
        *cols = 80;
    }
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Screen Buffer Management
 * ══════════════════════════════════════════════════════════════════════════════ */

static int buffer_init(ns_screen_buffer *buf, int rows, int cols)
{
    buf->rows  = rows;
    buf->cols  = cols;
    buf->cells = calloc((size_t)(rows * cols), sizeof(ns_cell));
    if (!buf->cells) return -1;

    /* Initialize all cells to space with default colors */
    for (int i = 0; i < rows * cols; i++) {
        buf->cells[i].ch[0] = ' ';
        buf->cells[i].ch[1] = '\0';
        buf->cells[i].fg    = NS_COLOR_FG_WHITE;
        buf->cells[i].bg    = NS_COLOR_BG_DARK;
        buf->cells[i].bold  = false;
        buf->cells[i].dim   = false;
    }

    return 0;
}

static void buffer_free(ns_screen_buffer *buf)
{
    free(buf->cells);
    buf->cells = NULL;
}

static ns_cell *cell_at(ns_screen_buffer *buf, int row, int col)
{
    if (row < 0 || row >= buf->rows || col < 0 || col >= buf->cols)
        return NULL;
    return &buf->cells[row * buf->cols + col];
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Raw Terminal Mode
 * ══════════════════════════════════════════════════════════════════════════════ */

static int enter_raw_mode(ns_tui_engine *tui)
{
    if (tcgetattr(STDIN_FILENO, &tui->original_termios) < 0)
        return -1;

    struct termios raw = tui->original_termios;
    raw.c_iflag &= (tcflag_t)~(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag &= (tcflag_t)~(OPOST);
    raw.c_cflag |= CS8;
    raw.c_lflag &= (tcflag_t)~(ECHO | ICANON | IEXTEN | ISIG);

    /* Non-blocking reads: return immediately with 0 if no input */
    raw.c_cc[VMIN]  = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) < 0)
        return -1;

    tui->raw_mode_active = true;
    return 0;
}

static void exit_raw_mode(ns_tui_engine *tui)
{
    if (tui->raw_mode_active) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &tui->original_termios);
        tui->raw_mode_active = false;
    }
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Layout Computation
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Compute pane geometry for the four display regions.
 *
 *  ┌─── Dashboard ──────────┐┌─── Threat Feed ─────────┐
 *  │                        ││                          │
 *  │  ~ 40% height         ││  ~ 40% height            │
 *  │                        ││                          │
 *  ╰────────────────────────╯╰──────────────────────────╯
 *  ┌─── Ledger Explorer ───────────────────────────────┐
 *  │                                                    │
 *  │  remaining height - 1 (for status bar)            │
 *  │                                                    │
 *  ╰───────────────────────────────────────────────────╯
 *  ─ status bar ──────────────────────────────────────── 
 */
static void compute_layout(ns_tui_engine *tui, int rows, int cols)
{
    int top_height    = (rows - 1) * 40 / 100;    /* 40% for top row       */
    if (top_height < 6) top_height = 6;

    int bottom_height = rows - 1 - top_height;    /* Remaining for ledger  */
    if (bottom_height < 4) bottom_height = 4;

    int left_width    = cols / 2;                  /* 50% split             */
    int right_width   = cols - left_width;

    /* Dashboard (top-left) */
    tui->pane_dashboard.x = 0;
    tui->pane_dashboard.y = 0;
    tui->pane_dashboard.w = left_width;
    tui->pane_dashboard.h = top_height;

    /* Threat Feed (top-right) */
    tui->pane_threat.x = left_width;
    tui->pane_threat.y = 0;
    tui->pane_threat.w = right_width;
    tui->pane_threat.h = top_height;

    /* Ledger Explorer (bottom, full width) */
    tui->pane_ledger.x = 0;
    tui->pane_ledger.y = top_height;
    tui->pane_ledger.w = cols;
    tui->pane_ledger.h = bottom_height;

    /* Status Bar (very bottom row) */
    tui->pane_status.x = 0;
    tui->pane_status.y = rows - 1;
    tui->pane_status.w = cols;
    tui->pane_status.h = 1;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Drawing Primitives
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_tui_clear_back — Fill the entire back buffer with spaces and default
 *                     dark background.
 */
void ns_tui_clear_back(ns_tui_engine *tui)
{
    for (int i = 0; i < tui->back.rows * tui->back.cols; i++) {
        tui->back.cells[i].ch[0] = ' ';
        tui->back.cells[i].ch[1] = '\0';
        tui->back.cells[i].fg    = NS_COLOR_FG_WHITE;
        tui->back.cells[i].bg    = NS_COLOR_BG_DARK;
        tui->back.cells[i].bold  = false;
        tui->back.cells[i].dim   = false;
    }
}

/*
 * ns_tui_draw_text — Write a formatted string into the back buffer at
 *                    (row, col) with the specified colors.
 */
void ns_tui_draw_text(ns_tui_engine *tui, int row, int col,
                      ns_color fg, ns_color bg, bool bold,
                      const char *fmt, ...)
{
    char buf[512];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    int pos = col;
    for (int i = 0; buf[i] && pos < tui->back.cols; i++) {
        /* Handle multi-byte UTF-8 */
        unsigned char c = (unsigned char)buf[i];
        int byte_len = 1;

        if (c >= 0xC0 && c < 0xE0)      byte_len = 2;
        else if (c >= 0xE0 && c < 0xF0)  byte_len = 3;
        else if (c >= 0xF0 && c < 0xF8)  byte_len = 4;

        ns_cell *cell = cell_at(&tui->back, row, pos);
        if (!cell) break;

        /* Copy the UTF-8 character */
        int j;
        for (j = 0; j < byte_len && buf[i + j]; j++) {
            cell->ch[j] = buf[i + j];
        }
        cell->ch[j] = '\0';

        cell->fg   = fg;
        cell->bg   = bg;
        cell->bold = bold;
        cell->dim  = false;

        /* Skip the extra bytes of multi-byte chars */
        i += byte_len - 1;
        pos++;
    }
}

/*
 * ns_tui_draw_box — Draw a rounded box with optional centered title.
 *
 *  ╭── Title ─────────────────────────╮
 *  │                                  │
 *  │                                  │
 *  ╰──────────────────────────────────╯
 */
void ns_tui_draw_box(ns_tui_engine *tui, const ns_pane_rect *r,
                     ns_color border_color, const char *title)
{
    if (r->w < 4 || r->h < 3) return;

    /* Top border */
    ns_tui_draw_text(tui, r->y, r->x, border_color, NS_COLOR_BG_DARK,
                     false, "%s", BOX_TL);
    for (int c = 1; c < r->w - 1; c++) {
        ns_tui_draw_text(tui, r->y, r->x + c, border_color,
                         NS_COLOR_BG_DARK, false, "%s", BOX_H);
    }
    ns_tui_draw_text(tui, r->y, r->x + r->w - 1, border_color,
                     NS_COLOR_BG_DARK, false, "%s", BOX_TR);

    /* Side borders */
    for (int row = 1; row < r->h - 1; row++) {
        ns_tui_draw_text(tui, r->y + row, r->x, border_color,
                         NS_COLOR_BG_DARK, false, "%s", BOX_V);
        ns_tui_draw_text(tui, r->y + row, r->x + r->w - 1, border_color,
                         NS_COLOR_BG_DARK, false, "%s", BOX_V);
    }

    /* Bottom border */
    ns_tui_draw_text(tui, r->y + r->h - 1, r->x, border_color,
                     NS_COLOR_BG_DARK, false, "%s", BOX_BL);
    for (int c = 1; c < r->w - 1; c++) {
        ns_tui_draw_text(tui, r->y + r->h - 1, r->x + c, border_color,
                         NS_COLOR_BG_DARK, false, "%s", BOX_H);
    }
    ns_tui_draw_text(tui, r->y + r->h - 1, r->x + r->w - 1, border_color,
                     NS_COLOR_BG_DARK, false, "%s", BOX_BR);

    /* Title (centered in top border) */
    if (title && title[0]) {
        int title_len = (int)strlen(title);
        int max_title  = r->w - 6;
        if (title_len > max_title) title_len = max_title;
        if (title_len <= 0) return;

        int title_x = r->x + 2;

        ns_tui_draw_text(tui, r->y, title_x, border_color,
                         NS_COLOR_BG_DARK, false, " ");
        ns_tui_draw_text(tui, r->y, title_x + 1,
                         NS_COLOR_FG_BRIGHT_WHITE, NS_COLOR_BG_DARK,
                         true, "%.*s", title_len, title);
        ns_tui_draw_text(tui, r->y, title_x + 1 + title_len,
                         border_color, NS_COLOR_BG_DARK, false, " ");
    }
}

/*
 * ns_tui_draw_meter — Render a horizontal bar meter.
 *
 *   Label [████████░░░░] 72%
 */
void ns_tui_draw_meter(ns_tui_engine *tui, int row, int col, int width,
                       double fraction, ns_color fill_color,
                       const char *label)
{
    if (fraction < 0.0) fraction = 0.0;
    if (fraction > 1.0) fraction = 1.0;

    int label_len = label ? (int)strlen(label) : 0;
    int pct_space = 5;  /* " 99%" */
    int bar_width = width - label_len - pct_space - 3; /* [ ] */
    if (bar_width < 3) bar_width = 3;

    int filled = (int)(fraction * bar_width);

    /* Label */
    if (label) {
        ns_tui_draw_text(tui, row, col, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "%s", label);
        col += label_len;
    }

    /* Opening bracket */
    ns_tui_draw_text(tui, row, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, " [");
    col += 2;

    /* Filled portion */
    for (int i = 0; i < filled && i < bar_width; i++) {
        ns_tui_draw_text(tui, row, col + i, fill_color,
                         NS_COLOR_BG_DARK, false, "%s", METER_FULL);
    }

    /* Empty portion */
    for (int i = filled; i < bar_width; i++) {
        ns_tui_draw_text(tui, row, col + i, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "%s", METER_EMPTY);
    }
    col += bar_width;

    /* Closing bracket + percentage */
    ns_tui_draw_text(tui, row, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, "] ");
    col += 2;
    ns_tui_draw_text(tui, row, col, NS_COLOR_FG_BRIGHT_WHITE,
                     NS_COLOR_BG_DARK, true, "%2d%%", (int)(fraction * 100));
}

/*
 * ns_tui_draw_sparkline — Render a throughput graph using block characters.
 *
 * The sparkline is scaled relative to the peak value in the ring buffer.
 * Characters: ▁▂▃▄▅▆▇█ (8 levels of fill)
 */
void ns_tui_draw_sparkline(ns_tui_engine *tui, int row, int col, int width,
                           const ns_sparkline *data, ns_color color)
{
    double peak = data->peak > 0.0 ? data->peak : 1.0;

    int display_count = (data->count < width) ? data->count : width;
    int start_idx;

    if (data->count <= width) {
        start_idx = 0;
    } else {
        start_idx = (data->head - width + NS_SPARKLINE_HISTORY)
                    % NS_SPARKLINE_HISTORY;
    }

    /* Pad left if we have fewer samples than width */
    int pad = width - display_count;
    for (int i = 0; i < pad; i++) {
        ns_tui_draw_text(tui, row, col + i, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, " ");
    }

    for (int i = 0; i < display_count; i++) {
        int idx = (start_idx + i) % NS_SPARKLINE_HISTORY;
        double val = data->samples[idx];
        int level = (int)((val / peak) * 8.0);
        if (level < 0) level = 0;
        if (level > 8) level = 8;

        ns_tui_draw_text(tui, row, col + pad + i, color,
                         NS_COLOR_BG_DARK, false, "%s", SPARK_CHARS[level]);
    }
}

/*
 * ns_tui_draw_hexdump — Render a hex dump of raw bytes.
 *
 *  00000000  48 65 6c 6c  6f 20 57 6f  Hello Wo
 */
void ns_tui_draw_hexdump(ns_tui_engine *tui, int row, int col,
                         int width, int max_rows,
                         const uint8_t *data, size_t len)
{
    (void)width;
    int bytes_per_row = 8;
    size_t offset = 0;

    for (int r = 0; r < max_rows && offset < len; r++) {
        /* Offset */
        ns_tui_draw_text(tui, row + r, col, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "%08zx  ", offset);

        int hex_col = col + 10;
        int ascii_col = col + 10 + bytes_per_row * 3 + 1;

        /* Hex bytes */
        for (int b = 0; b < bytes_per_row; b++) {
            if (offset + (size_t)b < len) {
                ns_tui_draw_text(tui, row + r, hex_col + b * 3,
                                 NS_COLOR_FG_BRIGHT_CYAN, NS_COLOR_BG_DARK,
                                 false, "%02x ", data[offset + b]);
            } else {
                ns_tui_draw_text(tui, row + r, hex_col + b * 3,
                                 NS_COLOR_FG_GRAY, NS_COLOR_BG_DARK,
                                 false, "   ");
            }
        }

        /* ASCII representation */
        for (int b = 0; b < bytes_per_row && offset + (size_t)b < len; b++) {
            uint8_t byte = data[offset + (size_t)b];
            char ch = (byte >= 0x20 && byte <= 0x7E) ? (char)byte : '.';
            ns_tui_draw_text(tui, row + r, ascii_col + b,
                             NS_COLOR_FG_GREEN, NS_COLOR_BG_DARK,
                             false, "%c", ch);
        }

        offset += (size_t)bytes_per_row;
    }
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Diff-Based Flush (Double Buffer)
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * ns_tui_flush — Compare front and back buffers cell-by-cell.
 *                Emit ANSI escape sequences ONLY for changed cells.
 *                Then copy back → front for the next frame's diff.
 */
void ns_tui_flush(ns_tui_engine *tui)
{
    /* Build the entire output in a large buffer to minimize write() calls */
    size_t buf_size = (size_t)(tui->back.rows * tui->back.cols) * 48;
    char *out = malloc(buf_size);
    if (!out) return;

    size_t pos = 0;
    int last_row = -1, last_col = -1;
    ns_color last_fg = NS_COLOR_COUNT;
    ns_color last_bg = NS_COLOR_COUNT;
    bool last_bold = false;

    for (int r = 0; r < tui->back.rows; r++) {
        for (int c = 0; c < tui->back.cols; c++) {
            ns_cell *back_cell  = cell_at(&tui->back, r, c);
            ns_cell *front_cell = cell_at(&tui->front, r, c);

            /* Skip unchanged cells (unless full redraw forced) */
            if (!tui->needs_full_redraw &&
                front_cell &&
                strcmp(back_cell->ch, front_cell->ch) == 0 &&
                back_cell->fg == front_cell->fg &&
                back_cell->bg == front_cell->bg &&
                back_cell->bold == front_cell->bold &&
                back_cell->dim  == front_cell->dim) {
                continue;
            }

            /* Position cursor if not sequential */
            if (r != last_row || c != last_col) {
                pos += (size_t)snprintf(out + pos, buf_size - pos,
                                        "\033[%d;%dH", r + 1, c + 1);
            }

            /* Emit color codes if changed */
            if (back_cell->fg != last_fg || back_cell->bg != last_bg ||
                back_cell->bold != last_bold) {
                pos += (size_t)snprintf(out + pos, buf_size - pos,
                                        "%s%s%s",
                                        ns_tui_color_code(back_cell->bg),
                                        ns_tui_color_code(back_cell->fg),
                                        back_cell->bold ? ANSI_BOLD : "");
                last_fg   = back_cell->fg;
                last_bg   = back_cell->bg;
                last_bold = back_cell->bold;
            }

            /* Emit character */
            size_t ch_len = strlen(back_cell->ch);
            if (pos + ch_len < buf_size) {
                memcpy(out + pos, back_cell->ch, ch_len);
                pos += ch_len;
            }

            last_row = r;
            last_col = c + 1;
        }
    }

    /* Reset colors at end */
    pos += (size_t)snprintf(out + pos, buf_size - pos, "%s", ANSI_RESET);

    /* Single write syscall for the entire frame */
    if (pos > 0) {
        (void)write(STDOUT_FILENO, out, pos);
    }

    free(out);

    /* Copy back → front */
    memcpy(tui->front.cells, tui->back.cells,
           (size_t)(tui->back.rows * tui->back.cols) * sizeof(ns_cell));

    tui->needs_full_redraw = false;
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Pane Renderers
 * ══════════════════════════════════════════════════════════════════════════════ */

/*
 * Dashboard pane — throughput sparkline, pool capacity meter, queue meter.
 */
void ns_tui_render_dashboard(ns_tui_engine *tui,
                             const ns_object_pool *pool,
                             const ns_ingestion_queue *queue,
                             const ns_net_engine *engine)
{
    const ns_pane_rect *r = &tui->pane_dashboard;

    ns_tui_draw_box(tui, r, NS_COLOR_FG_CYAN, "Dashboard");

    int inner_x = r->x + 2;
    int inner_w = r->w - 4;
    int row = r->y + 2;

    /* Packets captured counter */
    ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, "Packets: ");
    ns_tui_draw_text(tui, row, inner_x + 9, NS_COLOR_FG_BRIGHT_GREEN,
                     NS_COLOR_BG_DARK, true, "%lu",
                     (unsigned long)engine->packets_captured);
    row++;

    /* Bytes counter */
    double mb = (double)engine->bytes_total / (1024.0 * 1024.0);
    ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, "Traffic: ");
    ns_tui_draw_text(tui, row, inner_x + 9, NS_COLOR_FG_BRIGHT_CYAN,
                     NS_COLOR_BG_DARK, true, "%.2f MB", mb);
    row++;

    /* Sparkline (throughput) */
    if (row < r->y + r->h - 3) {
        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "RX ");
        int spark_w = inner_w - 3;
        if (spark_w > NS_SPARKLINE_HISTORY) spark_w = NS_SPARKLINE_HISTORY;
        ns_tui_draw_sparkline(tui, row, inner_x + 3, spark_w,
                              &tui->sparkline_rx, NS_COLOR_FG_BRIGHT_GREEN);
        row++;
    }

    /* Pool capacity meter */
    if (row < r->y + r->h - 2) {
        double pool_used = 1.0 - ((double)pool->free_count /
                                  (double)pool->capacity);
        ns_tui_draw_meter(tui, row, inner_x, inner_w, pool_used,
                          NS_COLOR_FG_BRIGHT_CYAN, "Pool ");
        row++;
    }

    /* Queue fill meter */
    if (row < r->y + r->h - 2) {
        size_t qd = ns_queue_depth((ns_ingestion_queue *)queue);
        double queue_fill = (double)qd / (double)pool->capacity;
        ns_tui_draw_meter(tui, row, inner_x, inner_w, queue_fill,
                          NS_COLOR_FG_YELLOW, "Queue");
        row++;
    }

    /* Dropped counter */
    if (row < r->y + r->h - 2 && engine->packets_dropped > 0) {
        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_BRIGHT_RED,
                         NS_COLOR_BG_DARK, true, "Drops: %lu",
                         (unsigned long)engine->packets_dropped);
    }
}

/*
 * Threat Feed pane — scrollable list of detected threats.
 */
void ns_tui_render_threat_feed(ns_tui_engine *tui,
                               const ns_threat_sieve *sieve)
{
    const ns_pane_rect *r = &tui->pane_threat;

    ns_tui_draw_box(tui, r, NS_COLOR_FG_BRIGHT_RED, "Threat Feed");

    int inner_x = r->x + 2;
    int max_rows = r->h - 3;
    int row = r->y + 2;

    /* Blacklist count */
    ns_tui_draw_text(tui, r->y + 1, inner_x, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, "Blacklist: ");
    ns_tui_draw_text(tui, r->y + 1, inner_x + 11, NS_COLOR_FG_BRIGHT_RED,
                     NS_COLOR_BG_DARK, true, "%zu IPs",
                     ns_bst_count(sieve));
    row++;

    const ns_threat_feed *feed = &tui->threat_feed;

    if (feed->count == 0) {
        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "No threats detected");
        return;
    }

    /* Display most recent entries (bottom-up, newest at bottom) */
    int display_count = (feed->count < max_rows) ? feed->count : max_rows;
    int start = (feed->head + feed->count - display_count + NS_THREAT_FEED_MAX)
                % NS_THREAT_FEED_MAX;

    for (int i = 0; i < display_count && row < r->y + r->h - 1; i++) {
        int idx = (start + i) % NS_THREAT_FEED_MAX;
        const ns_threat_entry *entry = &feed->entries[idx];

        const char *proto_str = "???";
        if (entry->protocol == 6)  proto_str = "TCP";
        if (entry->protocol == 17) proto_str = "UDP";
        if (entry->protocol == 1)  proto_str = "ICMP";

        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_BRIGHT_RED,
                         NS_COLOR_BG_DARK, true,
                         "▪ %s", entry->src_ip);

        int x = inner_x + 2 + (int)strlen(entry->src_ip);
        ns_tui_draw_text(tui, row, x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, ":%u", entry->src_port);

        x += snprintf(NULL, 0, ":%u", entry->src_port);
        ns_tui_draw_text(tui, row, x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, " → ");

        x += 3;
        ns_tui_draw_text(tui, row, x, NS_COLOR_FG_BRIGHT_RED,
                         NS_COLOR_BG_DARK, false, "DROP");

        x += 5;
        ns_tui_draw_text(tui, row, x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "[%s]", proto_str);

        row++;
    }
}

/*
 * Ledger Explorer pane — hex dump of latest block + hash.
 */
void ns_tui_render_ledger(ns_tui_engine *tui,
                          const ns_forensic_ledger *ledger)
{
    const ns_pane_rect *r = &tui->pane_ledger;

    ns_tui_draw_box(tui, r, NS_COLOR_FG_BRIGHT_CYAN, "Ledger Explorer");

    int inner_x = r->x + 2;
    int row = r->y + 1;

    const ns_ledger_block *latest = ns_ledger_latest(ledger);
    if (!latest) {
        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "Empty chain");
        return;
    }

    /* Block header */
    ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_BRIGHT_WHITE,
                     NS_COLOR_BG_DARK, true, "BLK #%lu",
                     (unsigned long)latest->index);

    /* Chain length */
    int x = inner_x + 12;
    ns_tui_draw_text(tui, row, x, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, "Chain: %zu blocks",
                     ledger->length);
    row++;

    /* SHA-256 hash */
    char hex[NS_SHA256_HEX_SIZE];
    ns_sha256_to_hex(latest->self_hash, hex);

    ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_DARK, false, "SHA-256: ");
    /* Truncate hash display to fit pane width */
    int hash_max = r->w - 14;
    if (hash_max > 64) hash_max = 64;
    ns_tui_draw_text(tui, row, inner_x + 9, NS_COLOR_FG_BRIGHT_CYAN,
                     NS_COLOR_BG_DARK, false, "%.*s", hash_max, hex);
    row++;

    /* Previous hash */
    if (latest->index > 0) {
        char prev_hex[NS_SHA256_HEX_SIZE];
        ns_sha256_to_hex(latest->prev_hash, prev_hex);
        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "Prev:    ");
        ns_tui_draw_text(tui, row, inner_x + 9, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "%.*s", hash_max, prev_hex);
    }
    row++;

    /* Hex dump of payload */
    if (latest->payload_len > 0 && row < r->y + r->h - 1) {
        int max_hex_rows = r->y + r->h - 1 - row;
        ns_tui_draw_hexdump(tui, row, inner_x, r->w - 4,
                            max_hex_rows,
                            latest->payload, latest->payload_len);
    } else if (row < r->y + r->h - 1) {
        ns_tui_draw_text(tui, row, inner_x, NS_COLOR_FG_GRAY,
                         NS_COLOR_BG_DARK, false, "(genesis — no payload)");
    }
}

/*
 * Status Bar — bottom sticky bar with uptime, interface, thread count, etc.
 */
void ns_tui_render_status_bar(ns_tui_engine *tui,
                              const ns_net_engine *engine,
                              int thread_count)
{
    const ns_pane_rect *r = &tui->pane_status;

    /* Fill background */
    for (int c = 0; c < r->w; c++) {
        ns_tui_draw_text(tui, r->y, r->x + c, NS_COLOR_FG_BLACK,
                         NS_COLOR_BG_HIGHLIGHT, false, " ");
    }

    int col = r->x + 1;

    /* Logo */
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_BRIGHT_CYAN,
                     NS_COLOR_BG_HIGHLIGHT, true, "◆ NetSieve");
    col += 11;

    /* Separator */
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, " │ ");
    col += 3;

    /* Interface */
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_BRIGHT_WHITE,
                     NS_COLOR_BG_HIGHLIGHT, false, "%s", engine->iface);
    col += (int)strlen(engine->iface);

    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, " │ ");
    col += 3;

    /* Uptime */
    struct timespec now;
    ns_clock_now(&now);
    double elapsed = ns_clock_elapsed(&tui->start_time, &now);
    char uptime_buf[16];
    ns_format_uptime(elapsed, uptime_buf, sizeof(uptime_buf));

    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, "Up: ");
    col += 4;
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_BRIGHT_GREEN,
                     NS_COLOR_BG_HIGHLIGHT, false, "%s", uptime_buf);
    col += (int)strlen(uptime_buf);

    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, " │ ");
    col += 3;

    /* Threads */
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, "Threads: ");
    col += 9;
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_BRIGHT_WHITE,
                     NS_COLOR_BG_HIGHLIGHT, false, "%d", thread_count);
    col += snprintf(NULL, 0, "%d", thread_count);

    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, " │ ");
    col += 3;

    /* Packet count */
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_GRAY,
                     NS_COLOR_BG_HIGHLIGHT, false, "Pkts: ");
    col += 6;
    ns_tui_draw_text(tui, r->y, col, NS_COLOR_FG_BRIGHT_WHITE,
                     NS_COLOR_BG_HIGHLIGHT, false, "%lu",
                     (unsigned long)engine->packets_captured);

    /* Right-aligned quit hint */
    const char *hint = " q:quit ";
    int hint_len = (int)strlen(hint);
    if (r->w > hint_len + col) {
        ns_tui_draw_text(tui, r->y, r->x + r->w - hint_len,
                         NS_COLOR_FG_GRAY, NS_COLOR_BG_HIGHLIGHT,
                         false, "%s", hint);
    }
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  Master Frame Renderer
 * ══════════════════════════════════════════════════════════════════════════════ */

void ns_tui_render_frame(ns_tui_engine *tui,
                         const ns_object_pool *pool,
                         const ns_ingestion_queue *queue,
                         const ns_net_engine *engine,
                         const ns_threat_sieve *sieve,
                         const ns_forensic_ledger *ledger,
                         int thread_count)
{
    ns_tui_clear_back(tui);

    ns_tui_render_dashboard(tui, pool, queue, engine);
    ns_tui_render_threat_feed(tui, sieve);
    ns_tui_render_ledger(tui, ledger);
    ns_tui_render_status_bar(tui, engine, thread_count);

    ns_tui_flush(tui);
}

/* ══════════════════════════════════════════════════════════════════════════════
 *  TUI Lifecycle
 * ══════════════════════════════════════════════════════════════════════════════ */

int ns_tui_init(ns_tui_engine *tui)
{
    memset(tui, 0, sizeof(ns_tui_engine));

    /* Enter raw mode */
    if (enter_raw_mode(tui) < 0) {
        NS_LOG_ERROR("Failed to enter raw terminal mode");
        return -1;
    }

    /* Get terminal dimensions */
    int rows, cols;
    get_terminal_size(&rows, &cols);

    /* Allocate double buffers */
    if (buffer_init(&tui->front, rows, cols) < 0 ||
        buffer_init(&tui->back,  rows, cols) < 0) {
        exit_raw_mode(tui);
        return -1;
    }

    /* Compute pane layout */
    compute_layout(tui, rows, cols);

    /* Initialize sparklines */
    memset(&tui->sparkline_rx, 0, sizeof(ns_sparkline));
    memset(&tui->sparkline_tx, 0, sizeof(ns_sparkline));

    /* Initialize threat feed */
    memset(&tui->threat_feed, 0, sizeof(ns_threat_feed));

    /* Record start time */
    ns_clock_now(&tui->start_time);

    /* Install SIGWINCH handler */
    g_tui_ref = tui;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigwinch_handler;
    sigaction(SIGWINCH, &sa, NULL);

    /* Switch to alternate screen buffer + hide cursor */
    (void)write(STDOUT_FILENO, ANSI_ALT_SCREEN_ON, strlen(ANSI_ALT_SCREEN_ON));
    (void)write(STDOUT_FILENO, ANSI_HIDE_CURSOR, strlen(ANSI_HIDE_CURSOR));
    (void)write(STDOUT_FILENO, ANSI_CLEAR, strlen(ANSI_CLEAR));
    (void)write(STDOUT_FILENO, ANSI_HOME, strlen(ANSI_HOME));

    tui->needs_full_redraw = true;

    return 0;
}

void ns_tui_destroy(ns_tui_engine *tui)
{
    /* Show cursor + restore main screen */
    (void)write(STDOUT_FILENO, ANSI_SHOW_CURSOR, strlen(ANSI_SHOW_CURSOR));
    (void)write(STDOUT_FILENO, ANSI_ALT_SCREEN_OFF,
                strlen(ANSI_ALT_SCREEN_OFF));
    (void)write(STDOUT_FILENO, ANSI_RESET, strlen(ANSI_RESET));

    exit_raw_mode(tui);
    buffer_free(&tui->front);
    buffer_free(&tui->back);

    g_tui_ref = NULL;
}

void ns_tui_resize(ns_tui_engine *tui, int new_rows, int new_cols)
{
    buffer_free(&tui->front);
    buffer_free(&tui->back);

    buffer_init(&tui->front, new_rows, new_cols);
    buffer_init(&tui->back,  new_rows, new_cols);

    compute_layout(tui, new_rows, new_cols);

    tui->needs_full_redraw = true;

    /* Clear screen after resize */
    (void)write(STDOUT_FILENO, ANSI_CLEAR, strlen(ANSI_CLEAR));
}

/* ── Render Thread (not started separately in current design) ────────────── */

int ns_tui_start(ns_tui_engine *tui)
{
    tui->running = true;
    /* Render loop is driven by main() in this design.
     * The thread field is reserved for future async rendering. */
    return 0;
}

void ns_tui_stop(ns_tui_engine *tui)
{
    tui->running = false;
}
