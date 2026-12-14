CC       := gcc
CFLAGS   := -std=c11 -O2 -Wall -Wextra -D_WIN32_WINNT=0x0A00 -Iinclude
LDFLAGS = -static -lws2_32 -lwevtapi

BUILD_DIR := build
TARGET    := $(BUILD_DIR)/logcorr.exe

TEST_SRC  := tests/test_e2e_rules.c
TEST_BIN  := $(BUILD_DIR)/test_e2e_rules.exe

SRCS := \
	src/main.c \
	src/config.c \
	src/util/str_safe.c \
	src/util/time_util.c \
	src/util/hashmap.c \
	src/util/json_extract.c \
	src/norm/parser_web.c \
	src/norm/parser_cloud.c \
	src/norm/parser_auth.c \
	src/norm/normalizer.c \
	src/engine/state_store.c \
	src/engine/rules.c \
	src/engine/suppressor.c \
	src/ingest/file_tailer.c \
	src/ingest/win_evtx.c \
	src/output/reporter.c

OBJS     := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRCS))
LIB_OBJS := $(filter-out $(BUILD_DIR)/main.o,$(OBJS))
DEPS     := $(OBJS:.o=.d) $(BUILD_DIR)/test_e2e_rules.d

.PHONY: all clean rebuild run-once test

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)

$(BUILD_DIR)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(TEST_BIN): $(TEST_SRC) $(LIB_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP $< $(LIB_OBJS) -o $@ $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

-include $(DEPS)

clean:
	rm -rf $(BUILD_DIR)

rebuild: clean all

run-once: $(TARGET)
	./$(TARGET) --once