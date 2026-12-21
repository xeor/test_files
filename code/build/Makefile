# make && ./out/greet
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
CPPFLAGS += -Iinclude -DGREET_VERSION='"1.0.0"' -MMD -MP
OUT := out
SOURCES := $(wildcard src/*.c)
OBJECTS := $(SOURCES:src/%.c=$(OUT)/%.o)

.PHONY: all clean run
all: $(OUT)/greet

$(OUT)/greet: $(OUT)/main.o $(OUT)/libgreet.a
	$(CC) $(LDFLAGS) -o $@ $< -L$(OUT) -lgreet

$(OUT)/libgreet.a: $(OUT)/greet.o
	$(AR) rcs $@ $^

$(OUT)/%.o: src/%.c | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

$(OUT):
	mkdir -p $@

run: $(OUT)/greet
	./$< make

clean:
	rm -rf $(OUT)

-include $(OBJECTS:.o=.d)
