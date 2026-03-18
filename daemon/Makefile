CC = gcc
CFLAGS = -Wall -Wextra -g -O0 -pthread
SRCS = main.c http.c scan.c parsers.c
OBJS = $(SRCS:.c=.o)
TARGET = scanner-daemon

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET) *.o

.PHONY: all clean