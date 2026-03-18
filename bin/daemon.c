// daemon.c
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <time.h>

static int server_fd = -1;
static int scan_running = 0;
static time_t scan_start = 0;
static time_t scan_end = 0;

// buffer para guardar o JSON de resultado
static char *scan_result_json = NULL;

void handle_sigint(int sig) {
    (void)sig;
    if (server_fd >= 0) close(server_fd);
    free(scan_result_json);
    exit(0);
}

void send_response(int client_fd, int status, const char *content_type, const char *body) {
    char header[512];
    int len = body ? (int)strlen(body) : 0;

    snprintf(header, sizeof(header),
             "HTTP/1.1 %d OK\r\n"
             "Content-Type: %s\r\n"
             "Access-Control-Allow-Origin: *\r\n"
             "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
             "Access-Control-Allow-Headers: Content-Type\r\n"
             "Connection: close\r\n"
             "Content-Length: %d\r\n"
             "\r\n",
             status, content_type, len);

    write(client_fd, header, strlen(header));
    if (body && len > 0) {
        write(client_fd, body, len);
    }
}

void handle_get_status(int client_fd) {
    char buf[256];

    if (scan_running) {
        snprintf(buf, sizeof(buf),
                 "{ \"status\": \"running\", \"since\": %ld }\n",
                 (long)scan_start);
    } else {
        snprintf(buf, sizeof(buf),
                 "{ \"status\": \"idle\", \"last_end\": %ld }\n",
                 (long)scan_end);
    }

    send_response(client_fd, 200, "application/json", buf);
}

// Parser bem simples do -oG: extrai ip e portas abertas
// Exemplo de linha:
// Host: 192.168.1.1 ()  Ports: 22/open/tcp//ssh///, 80/open/tcp//http///
void parse_nmap_grepable(FILE *fp) {
    char line[4096];

    // começamos um JSON: { "hosts":[ ... ] }
    // vamos gerar algo tipo:
    // {
    //   "hosts": [
    //     {"ip":"192.168.1.1","ports":[22,80]},
    //     ...
    //   ]
    // }
    // Para simplicidade, fazemos tudo num buffer grande.
    free(scan_result_json);
    scan_result_json = NULL;

    // buffer inicial
    size_t cap = 8192;
    scan_result_json = malloc(cap);
    if (!scan_result_json) return;
    scan_result_json[0] = '\0';

    strcat(scan_result_json, "{ \"hosts\": [");

    int first_host = 1;

    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "Host:", 5) != 0)
            continue;

        // extrair IP
        char *p = strstr(line, "Host:");
        if (!p) continue;
        p += 5;

        while (*p == ' ' || *p == '\t') p++;
        char ip[64] = {0};
        int i = 0;
        while (*p && *p != ' ' && *p != '\t' && i < (int)sizeof(ip)-1) {
            ip[i++] = *p++;
        }
        ip[i] = '\0';
        if (ip[0] == '\0') continue;

        // achar "Ports:"
        char *ports = strstr(line, "Ports:");
        if (!ports) continue;
        ports += 6;

        // vamos copiar portas abertas para um pequeno array temporário
        int port_list[256];
        int port_count = 0;

        while (*ports) {
            while (*ports == ' ' || *ports == '\t' || *ports == ',')
                ports++;
            if (!*ports) break;

            int port = 0;
            if (sscanf(ports, "%d", &port) == 1) {
                // checar se é "open"
                char *slash = strchr(ports, '/');
                if (!slash) break;

                char state[16] = {0};
                if (sscanf(slash + 1, "%15[^/]", state) == 1) {
                    if (strcmp(state, "open") == 0 && port_count < 256) {
                        port_list[port_count++] = port;
                    }
                }
            }

            char *comma = strchr(ports, ',');
            if (!comma) break;
            ports = comma + 1;
        }

        // se não achou portas abertas, ignora
        if (port_count == 0) continue;

        // garantir espaço no buffer
        size_t need = strlen(scan_result_json) + 128 + port_count * 6;
        if (need > cap) {
            cap = need * 2;
            char *tmp = realloc(scan_result_json, cap);
            if (!tmp) return;
            scan_result_json = tmp;
        }

        if (!first_host) {
            strcat(scan_result_json, ",");
        }
        first_host = 0;

        strcat(scan_result_json, "{ \"ip\": \"");
        strcat(scan_result_json, ip);
        strcat(scan_result_json, "\", \"ports\": [");

        for (int k = 0; k < port_count; k++) {
            char num[16];
            snprintf(num, sizeof(num), "%d", port_list[k]);
            if (k > 0) strcat(scan_result_json, ",");
            strcat(scan_result_json, num);
        }

        strcat(scan_result_json, "] }");
    }

    strcat(scan_result_json, "] }\n");
}

void handle_post_scan(int client_fd, const char *body) {
    if (scan_running) {
        const char *resp = "{ \"error\": \"scan ja em execucao\" }\n";
        send_response(client_fd, 409, "application/json", resp);
        return;
    }

    // valor default
    char target[256] = "10.0.2.0/24";

    // parsing JSON minimalista para "targets": ["..."]
    const char *t = strstr(body, "\"targets\"");
    if (t) {
        t = strchr(t, '[');
        if (t) {
            t++;
            while (*t && (*t == ' ' || *t == '\t' || *t == '\"')) t++;
            int i = 0;
            while (*t && *t != '\"' && *t != ']' && i < (int)sizeof(target)-1) {
                target[i++] = *t++;
            }
            target[i] = '\0';
        }
    }

    scan_running = 1;
    scan_start = time(NULL);
    scan_end = 0;

    // Montar comando nmap
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "nmap -oG - %s 2>/dev/null", target);

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        scan_running = 0;
        scan_end = time(NULL);
        const char *resp = "{ \"ok\": false, \"msg\": \"falha ao executar nmap\" }\n";
        send_response(client_fd, 500, "application/json", resp);
        return;
    }

    // parsear saída
    parse_nmap_grepable(fp);
    pclose(fp);

    scan_running = 0;
    scan_end = time(NULL);

    const char *resp = "{ \"ok\": true, \"msg\": \"scan concluido\" }\n";
    send_response(client_fd, 200, "application/json", resp);
}

void handle_get_scan_result(int client_fd) {
    if (scan_running) {
        const char *resp = "{ \"error\": \"scan ainda em execucao\" }\n";
        send_response(client_fd, 409, "application/json", resp);
        return;
    }

    if (!scan_result_json) {
        const char *resp = "{ \"error\": \"sem resultado disponivel\" }\n";
        send_response(client_fd, 404, "application/json", resp);
        return;
    }

    send_response(client_fd, 200, "application/json", scan_result_json);
}

void handle_client(int client_fd) {
    char buffer[8192];
    int n = read(client_fd, buffer, sizeof(buffer) - 1);
    if (n <= 0) {
        close(client_fd);
        return;
    }
    buffer[n] = '\0';

    char method[8];
    char path[256];
    if (sscanf(buffer, "%7s %255s", method, path) != 2) {
        close(client_fd);
        return;
    }

    // OPTIONS (CORS)
    if (strncmp(method, "OPTIONS", 7) == 0) {
        const char *resp =
            "HTTP/1.1 204 No Content\r\n"
            "Access-Control-Allow-Origin: *\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Content-Type\r\n"
            "Connection: close\r\n"
            "\r\n";
        write(client_fd, resp, strlen(resp));
        close(client_fd);
        return;
    }

    // corpo
    char *body = strstr(buffer, "\r\n\r\n");
    if (body) body += 4; else body = buffer + n;

    if (strcmp(method, "GET") == 0 && strcmp(path, "/status") == 0) {
        handle_get_status(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/scan") == 0) {
        handle_post_scan(client_fd, body);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/scan/result") == 0) {
        handle_get_scan_result(client_fd);
    } else {
        const char *resp = "{ \"error\": \"not found\" }\n";
        send_response(client_fd, 404, "application/json", resp);
    }

    close(client_fd);
}

int main(void) {
    int client_fd;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);

    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(8080);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(server_fd);
        return 1;
    }

    if (listen(server_fd, 10) < 0) {
        perror("listen");
        close(server_fd);
        return 1;
    }

    printf("Daemon scanner ouvindo em 127.0.0.1:8080\n");

    for (;;) {
        client_fd = accept(server_fd, (struct sockaddr *)&addr, &addrlen);
        if (client_fd < 0) {
            perror("accept");
            continue;
        }
        handle_client(client_fd);
    }

    return 0;
}