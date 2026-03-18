CC = gcc
CFLAGS = -Wall -Wextra -Wno-format-truncation -g -O2 -pthread
SRCS = main.c http.c scan.c parsers.c
OBJS = $(SRCS:.c=.o)
TARGET = scanner-daemon
PREFIX ?= /usr/local

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $<

install: $(TARGET)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 $(TARGET) $(DESTDIR)$(PREFIX)/bin/
	install -d $(DESTDIR)/etc/scanner-daemon
	cp *.html *.css *.js $(DESTDIR)/etc/scanner-daemon/ 2>/dev/null || true

uninstall:
	rm -f $(PREFIX)/bin/$(TARGET)

clean:
	rm -f $(TARGET) *.o

.PHONY: all install uninstall clean