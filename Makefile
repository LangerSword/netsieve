# ════════════════════════════════════════════════════════════════════════════════
#  NetSieve — Makefile
# ════════════════════════════════════════════════════════════════════════════════

CC        := gcc
CFLAGS    := -std=c11 -Wall -Wextra -pedantic -O2 -g -pthread
CPPFLAGS  := -Iinclude
LDFLAGS   := -pthread

SRC_DIR   := src
BUILD_DIR := build
INCLUDE   := include

# ── Source files ──────────────────────────────────────────────────────────────
SRCS := $(wildcard $(SRC_DIR)/*.c)
OBJS := $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRCS))

TARGET := netsieve

# ── Default target ────────────────────────────────────────────────────────────
.PHONY: all clean valgrind run

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c $(INCLUDE)/netsieve.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# ── Utility targets ──────────────────────────────────────────────────────────
clean:
	rm -rf $(BUILD_DIR) $(TARGET)

valgrind: $(TARGET)
	sudo valgrind --leak-check=full --track-origins=yes ./$(TARGET) lo

run: $(TARGET)
	sudo ./$(TARGET) lo

.PHONY: all clean valgrind run
