CC      = musl-gcc
CFLAGS  = -Wall -Wextra -Wpedantic -static -Iincludes
LDFLAGS = -static

SRC_DIR   = src
BUILD_DIR = build
TARGET    = $(BUILD_DIR)/portal

SRCS = $(wildcard $(SRC_DIR)/*.c)

RELEASE_DIR = $(BUILD_DIR)/release
DEBUG_DIR   = $(BUILD_DIR)/debug

RELEASE_OBJS = $(patsubst $(SRC_DIR)/%.c,$(RELEASE_DIR)/%.o,$(SRCS))
DEBUG_OBJS   = $(patsubst $(SRC_DIR)/%.c,$(DEBUG_DIR)/%.o,$(SRCS))

RELEASE_CFLAGS = $(CFLAGS) -O2 -DNDEBUG
DEBUG_CFLAGS   = $(CFLAGS) -O0 -g3 -DDEBUG

RELEASE_TARGET = $(RELEASE_DIR)/portal
DEBUG_TARGET   = $(DEBUG_DIR)/portal

.PHONY: all release debug clean

all: release debug

release: $(RELEASE_TARGET)
	strip $(RELEASE_TARGET)

debug: $(DEBUG_TARGET)

$(RELEASE_TARGET): $(RELEASE_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

$(DEBUG_TARGET): $(DEBUG_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^

HEADERS = $(wildcard includes/*.h)

$(RELEASE_DIR)/%.o: $(SRC_DIR)/%.c $(HEADERS) | $(RELEASE_DIR)
	$(CC) $(RELEASE_CFLAGS) -c -o $@ $<

$(DEBUG_DIR)/%.o: $(SRC_DIR)/%.c $(HEADERS) | $(DEBUG_DIR)
	$(CC) $(DEBUG_CFLAGS) -c -o $@ $<

$(RELEASE_DIR) $(DEBUG_DIR):
	mkdir -p $@

clean:
	rm -rf $(BUILD_DIR)
