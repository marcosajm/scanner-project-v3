#include <emscripten/emscripten.h>

// Exemplo: calcula um "score" simples a partir de hosts e portas
EMSCRIPTEN_KEEPALIVE
int calc_score(int host_count, int port_count) {
    // regra arbitrária
    return host_count * 10 + port_count;
}