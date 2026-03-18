CC=gcc
CFLAGS=-Wall -Wextra -g -O0 -pthread

OBJS=main.o http.o scan.o

all: scanner-daemon

scanner-daemon: $(OBJS)
	$(CC) $(CFLAGS) -o scanner-daemon $(OBJS)

main.o: main.c http.h scan.h
http.o: http.c http.h scan.h
scan.o: scan.c scan.h

clean:
	rm -f scanner-daemon $(OBJS)