EMCC=emcc
CFLAGS=-O2

all: scan.js

scan.js: scan.c
	$(EMCC) scan.c $(CFLAGS) -s WASM=1 \
	       -s EXPORTED_FUNCTIONS='["_calc_score"]' \
	       -s EXPORTED_RUNTIME_METHODS='["cwrap"]' \
	       -o scan.js

clean:
	rm -f scan.js scan.wasm