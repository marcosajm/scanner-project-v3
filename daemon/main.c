// main.c
#include "scan.h"
#include "http.h"

int main(void) {
    scan_init();
    return http_server_listen_loop(8080);
}