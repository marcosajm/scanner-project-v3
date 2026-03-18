// http.c
#include "http.h"
#include "scan.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>

static int server_fd = -1;

typedef struct {
    char target[256];
    char scan_type[32];
    char ports[128];
    char timing[8];
} scan_request_t;

static void send_response(int client_fd, int status, const char *content_type, const char *body) {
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

// parse ?id=123 from path like "/scan/status?id=123"
static int parse_id_from_path(const char *path) {
    const char *q = strchr(path, '?');
    if (!q) return -1;
    q++;
    const char *idp = strstr(q, "id=");
    if (!idp) return -1;
    idp += 3;
    return atoi(idp);
}

// very simple JSON parsing for target, scan_type, ports, timing
static void parse_scan_request(const char *body, scan_request_t *req) {
    memset(req, 0, sizeof(*req));
    
    fprintf(stderr, "=== DEBUG JSON INPUT ===\nRAW BODY: %.300s...\n", body);
    
    // 1. TARGET
    char *t_start = strstr(body, "\"targets\":[");
    if (t_start) {
        t_start += 11; // Skip "\"targets\":[
        while (*t_start && (*t_start == ' ' || *t_start == '[' || *t_start == '\"')) t_start++;
        int i = 0;
        while (*t_start && *t_start != '\"' && *t_start != ']' && i < 255) {
            req->target[i++] = *t_start++;
        }
        req->target[i] = '\0';
    } else {
        strncpy(req->target, "192.168.1.0/24", sizeof(req->target)-1);
    }
    
    // 2. SCAN_TYPE
    char *s_start = strstr(body, "\"scan_type\":");
    if (s_start) {
        s_start = strchr(s_start, ':');
        if (s_start) {
            s_start++;
            while (*s_start && (*s_start == ' ' || *s_start == '\"')) s_start++;
            int i = 0;
            while (*s_start && *s_start != '\"' && *s_start != ',' && *s_start != '}' && i < 31) {
                req->scan_type[i++] = *s_start++;
            }
            req->scan_type[i] = '\0';
        }
    } else {
        strncpy(req->scan_type, "syn", sizeof(req->scan_type)-1);
    }
    
    // 🔥 3. PORTS - MANUAL PARSING QUE FUNCIONA!
    char *p_start = strstr(body, "\"ports\":");
    if (p_start) {
        p_start = strchr(p_start, ':');
        if (p_start) {
            p_start++; // Após :
            // Pula espaços, aspas, [
            while (*p_start && (*p_start == ' ' || *p_start == '\t' || *p_start == '[' || *p_start == '\"')) p_start++;
            
            int i = 0;
            // Captura TUDO até ", ] ou }
            while (*p_start && i < 127) {
                if (*p_start == '\"' || *p_start == ']' || *p_start == '}') break;
                req->ports[i++] = *p_start++;
            }
            req->ports[i] = '\0';
        }
    }
    
    // 4. TIMING
    char *ti_start = strstr(body, "\"timing\":");
    if (ti_start) {
        ti_start = strchr(ti_start, ':');
        if (ti_start) {
            ti_start++;
            while (*ti_start && (*ti_start == ' ' || *ti_start == '\"')) ti_start++;
            int i = 0;
            while (*ti_start && *ti_start != '\"' && *ti_start != ',' && *ti_start != '}' && i < 7) {
                req->timing[i++] = *ti_start++;
            }
            req->timing[i] = '\0';
        }
    }
    
    // ✅ NORMALIZA VÍRGULA → ESPAÇO
    char final_ports[128] = {0};
    int j = 0;
    for (int i = 0; req->ports[i] && j < 127; i++) {
        if (req->ports[i] == ',') {
            final_ports[j++] = ' ';  // , → espaço
        } else {
            final_ports[j++] = req->ports[i];
        }
    }
    final_ports[j] = '\0';
    
    strncpy(req->ports, final_ports, sizeof(req->ports)-1);
    
    // 🎯 DEBUG COMPLETO
    fprintf(stderr, "DEBUG RAW PARSE:\n");
    fprintf(stderr, "  target='%s'\n", req->target);
    fprintf(stderr, "  scan_type='%s'\n", req->scan_type);
    fprintf(stderr, "  ports_RAW='%s'\n", req->ports);
    fprintf(stderr, "  ports_FINAL='%s'\n", final_ports);
    fprintf(stderr, "  timing='%s'\n", req->timing);
    fprintf(stderr, "=======================\n\n");
}

static void handle_client(int client_fd) {
    char buffer[8192];
    int n = read(client_fd, buffer, sizeof(buffer) - 1);
    if (n <= 0) {
        close(client_fd);
        return;
    }
    buffer[n] = '\0';

    char method[8];
    char path[512];
    if (sscanf(buffer, "%7s %511s", method, path) != 2) {
        close(client_fd);
        return;
    }

    // CORS preflight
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

    char *body = strstr(buffer, "\r\n\r\n");
    if (body) body += 4; else body = buffer + n;

    // POST /scan -> create job with params
    if (strcmp(method, "POST") == 0 && strcmp(path, "/scan") == 0) {
        scan_request_t req;
        parse_scan_request(body, &req);

        int id = scan_create_with_params(req.target, req.scan_type,
                                         req.ports, req.timing);
        if (id < 0) {
            const char *resp = "{ \"ok\": false, \"error\": \"nao foi possivel criar scan\" }\n";
            send_response(client_fd, 500, "application/json", resp);
        } else {
            char resp[128];
            snprintf(resp, sizeof(resp),
                     "{ \"ok\": true, \"id\": %d }\n", id);
            send_response(client_fd, 200, "application/json", resp);
        }

    // GET /scan/list
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/scan/list") == 0) {
        char *json = scan_list_jobs_json();
        if (!json) {
            const char *resp = "{ \"scans\": [] }\n";
            send_response(client_fd, 200, "application/json", resp);
        } else {
            send_response(client_fd, 200, "application/json", json);
            free(json);
        }

    // GET /scan/status?id=X
    } else if (strcmp(method, "GET") == 0 && strncmp(path, "/scan/status", 12) == 0) {
        int id = parse_id_from_path(path);
        if (id < 0) {
            const char *resp = "{ \"error\": \"id invalido\" }\n";
            send_response(client_fd, 400, "application/json", resp);
        } else {
            scan_job_t job;
            if (scan_get(id, &job) != 0) {
                const char *resp = "{ \"error\": \"scan nao encontrado\" }\n";
                send_response(client_fd, 404, "application/json", resp);
            } else {
                char resp[512];
                snprintf(resp, sizeof(resp),
                         "{ \"id\": %d, \"target\": \"%s\", \"scan_type\": \"%s\", "
                         "\"ports\": \"%s\", \"timing\": \"%s\", "
                         "\"state\": \"%s\", \"start_time\": %ld, \"end_time\": %ld }\n",
                         job.id, job.target, job.scan_type,
                         job.ports, job.timing,
                         job.state == SCAN_STATE_PENDING ? "pending" :
                         job.state == SCAN_STATE_RUNNING ? "running" :
                         job.state == SCAN_STATE_DONE    ? "done"    : "error",
                         (long)job.start_time, (long)job.end_time);
                send_response(client_fd, 200, "application/json", resp);
            }
        }

    // GET /scan/result?id=X
    } else if (strcmp(method, "GET") == 0 && strncmp(path, "/scan/result", 12) == 0) {
        int id = parse_id_from_path(path);
        if (id < 0) {
            const char *resp = "{ \"error\": \"id invalido\" }\n";
            send_response(client_fd, 400, "application/json", resp);
        } else {
            const char *json = scan_get_result_json(id);
            if (!json) {
                const char *resp = "{ \"error\": \"resultado nao disponivel\" }\n";
                send_response(client_fd, 404, "application/json", resp);
            } else {
                send_response(client_fd, 200, "application/json", json);
            }
        }

    } else {
        const char *resp = "{ \"error\": \"not found\" }\n";
        send_response(client_fd, 404, "application/json", resp);
    }

    close(client_fd);
}

static void handle_sigint(int sig) {
    (void)sig;
    if (server_fd >= 0) close(server_fd);
    _exit(0);
}

int http_server_listen_loop(int port) {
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
    addr.sin_port = htons(port);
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

    printf("Daemon scanner ouvindo em 127.0.0.1:%d\n", port);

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