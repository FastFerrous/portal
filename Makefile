CC      = musl-gcc
CFLAGS  = -Wall -Wextra -Wpedantic -static -Iincludes
LDFLAGS = -static -Wl,--gc-sections

TLS_BACKEND ?= wolfssl

SRC_DIR   = src
BUILD_DIR = build

SRCS = $(filter-out $(SRC_DIR)/tls_%.c, $(wildcard $(SRC_DIR)/*.c))
SRCS += $(SRC_DIR)/tls_$(TLS_BACKEND).c

ifeq ($(TLS_BACKEND),wolfssl)
  CFLAGS  += -DWOLFSSL_USER_SETTINGS -Ideps -Ideps/wolfssl
  LDFLAGS += -Ldeps/wolfssl/build -lwolfssl
endif

# ifeq ($(TLS_BACKEND),mbedtls)
#   CFLAGS  += -Ideps/mbedtls/include
#   LDFLAGS += -Ldeps/mbedtls/build/library -lmbedtls -lmbedx509 -lmbedcrypto
# endif

RELEASE_DIR = $(BUILD_DIR)/release
DEBUG_DIR   = $(BUILD_DIR)/debug

RELEASE_OBJS = $(patsubst $(SRC_DIR)/%.c,$(RELEASE_DIR)/%.o,$(SRCS))
DEBUG_OBJS   = $(patsubst $(SRC_DIR)/%.c,$(DEBUG_DIR)/%.o,$(SRCS))

RELEASE_CFLAGS = $(CFLAGS) -O2 -DNDEBUG
DEBUG_CFLAGS   = $(CFLAGS) -O0 -g3 -DPORTAL_DEBUG

RELEASE_TARGET = $(RELEASE_DIR)/portal
DEBUG_TARGET   = $(DEBUG_DIR)/portal

.PHONY: all release debug clean

all: release debug

release: $(RELEASE_TARGET)
	strip $(RELEASE_TARGET)

debug: $(DEBUG_TARGET)

$(RELEASE_TARGET): $(RELEASE_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

$(DEBUG_TARGET): $(DEBUG_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

HEADERS = $(wildcard includes/*.h)

$(RELEASE_DIR)/%.o: $(SRC_DIR)/%.c $(HEADERS) | $(RELEASE_DIR)
	$(CC) $(RELEASE_CFLAGS) -c -o $@ $<

$(DEBUG_DIR)/%.o: $(SRC_DIR)/%.c $(HEADERS) | $(DEBUG_DIR)
	$(CC) $(DEBUG_CFLAGS) -c -o $@ $<

$(RELEASE_DIR) $(DEBUG_DIR):
	mkdir -p $@

clean:
	rm -rf $(BUILD_DIR)
