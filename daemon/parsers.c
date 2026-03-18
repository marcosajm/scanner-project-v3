#include "parsers.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

// 1. PORTAS BÁSICAS (teu código atual otimizado)
void parse_ports_basic(FILE *fp, char **out_json) {
    if (!fp || !out_json) return;
    
    char line[1024];
    size_t cap = 8192;
    char *buf = malloc(cap);
    if (!buf) { *out_json = NULL; return; }

    size_t pos = snprintf(buf, cap, "{ \"type\": \"ports\", \"scan_time\": %ld, \"hosts\": [", (long)time(NULL));
    int first_host = 1;

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\n")] = '\0';
        if (strncmp(line, "Host: ", 6) != 0) continue;

        char ip[64] = {0};
        if (sscanf(line, "Host: %63s", ip) != 1) continue;
        char *paren = strchr(ip, '(');
        if (paren) *paren = '\0';
        if (strlen(ip) < 7) continue;

        // ✅ CORREÇÃO SEGFAULT - PARSER SEGURO
        char ports_json[1024] = {0};
        int open_ports = 0;
        char *ports_start = strstr(line, "Ports: ");
        
        if (ports_start && ports_start[7]) {  // ✅ VERIFICA NULL terminator
            char *port_ptr = ports_start + 7;
            
            while (port_ptr && *port_ptr && open_ports < 100) {
                // Skip separadores com segurança
                while (port_ptr && *port_ptr && strchr(" \t,", *port_ptr)) {
                    port_ptr++;
                }
                if (!port_ptr || !*port_ptr) break;  // ✅ DUPLA PROTEÇÃO

                int port_num;
                if (sscanf(port_ptr, "%d", &port_num) == 1) {
                    char *slash = strchr(port_ptr, '/');
                    if (slash && strncmp(slash + 1, "open", 4) == 0) {
                        if (strlen(ports_json) > 0) strcat(ports_json, ",");
                        char tmp[16];
                        snprintf(tmp, sizeof(tmp), "\"%d\"", port_num);
                        strcat(ports_json, tmp);
                        open_ports++;
                        
                        fprintf(stderr, "DEBUG: Porta %d ABERTA em %s\n", port_num, ip);
                    }
                }
                
                port_ptr = strchr(port_ptr, ',');
                if (port_ptr) port_ptr++;
            }
        }

        // ✅ SEMPRE adiciona host (mesmo sem portas)
        while (pos + 512 > cap) {
            cap *= 2;
            char *nbuf = realloc(buf, cap);
            if (!nbuf) { free(buf); *out_json = NULL; return; }
            buf = nbuf;
        }

        char host_json[1024];
        snprintf(host_json, sizeof(host_json),
                "{ \"ip\": \"%s\", \"ports\": [%s], \"open_ports\": %d }",
                ip, strlen(ports_json) ? ports_json : "", open_ports);

        if (!first_host) buf[pos++] = ',';
        first_host = 0;
        size_t host_len = strlen(host_json);
        memcpy(buf + pos, host_json, host_len);
        pos += host_len;
    }

    while (pos + 4 > cap) {
        cap *= 2;
        char *nbuf = realloc(buf, cap);
        if (!nbuf) { free(buf); *out_json = NULL; return; }
        buf = nbuf;
    }
    
    memcpy(buf + pos, "] }", 3);
    buf[pos + 3] = '\0';
    *out_json = buf;
}

// 2. OS DETECTION (-O)
void parse_os_detection(FILE *fp, char **out_json) {
    char line[1024], os_details[512] = {0}, accuracy[32] = {0};
    char hosts[1024] = {0};
    int host_count = 0;

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\n")] = '\0';
        
        if (strstr(line, "Host: ")) {
            char ip[64]; sscanf(line, "Host: %63s", ip);
            if (strlen(hosts)) strcat(hosts, ",");
            snprintf(hosts + strlen(hosts), 64, "\"%s\"", ip);
            host_count++;
        }
        
        if (strstr(line, "OS details: ")) {
            strncpy(os_details, line + 11, sizeof(os_details)-1);
        }
        if (strstr(line, "OS CPE: ") || strstr(line, "accuracy: ")) {
            strncpy(accuracy, line, sizeof(accuracy)-1);
        }
    }

    char *buf = malloc(2048);
    if (!buf) { *out_json = NULL; return; }
    
    snprintf(buf, 2048,
        "{ \"type\": \"os\", \"scan_time\": %ld, "
        "\"os_details\": \"%s\", \"accuracy\": \"%s\", "
        "\"hosts\": [%s], \"host_count\": %d }",
        (long)time(NULL), os_details, accuracy, hosts, host_count);
    
    *out_json = buf;
}

// 3. VERSION DETECTION (-sV) - CORRIGIDO (segfault no loop)
void parse_version_service(FILE *fp, char **out_json) {
    char line[1024];
    size_t cap = 8192;
    char *buf = malloc(cap);
    if (!buf) { *out_json = NULL; return; }

    size_t pos = snprintf(buf, cap, "{ \"type\": \"version\", \"scan_time\": %ld, \"hosts\": [", (long)time(NULL));
    int first_host = 1;

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\n")] = '\0';
        if (strncmp(line, "Host: ", 6) != 0) continue;

        char ip[64] = {0}, services[2048] = {0};
        sscanf(line, "Host: %63s", ip);
        char *paren = strchr(ip, '('); if (paren) *paren = '\0';

        // Extrai versão de cada porta
        char *ports_start = strstr(line, "Ports: ");
        if (ports_start) {
            ports_start += 7;
            char *port_ptr = ports_start;
            
            while (port_ptr && *port_ptr) {
                // Ignora delimitadores iniciais
                while (*port_ptr && strchr(" \t,", *port_ptr)) port_ptr++;
                if (!*port_ptr) break;

                int port_num = atoi(port_ptr);
                char *slash1 = strchr(port_ptr, '/');
                if (!slash1) {
                    // Linha malformada: avança para a próxima vírgula, se houver
                    port_ptr = strchr(port_ptr, ',');
                    if (port_ptr) port_ptr++;
                    continue;
                }
                char *slash2 = strchr(slash1 + 1, '/');
                char *service_start = slash2 ? slash2 + 1 : NULL;

                if (service_start && strncmp(slash1 + 1, "open", 4) == 0) {
                    char service[128] = {0};
                    strncpy(service, service_start, 127);
                    char *end = strchr(service, '/');
                    if (end) *end = '\0';
                    
                    if (strlen(services)) strcat(services, ",");
                    char srv_json[256];
                    snprintf(srv_json, sizeof(srv_json), "\"%d/tcp\":\"%s\"", port_num, service);
                    strcat(services, srv_json);
                }

                // Avança para a próxima vírgula ou termina
                port_ptr = strchr(port_ptr, ',');
                if (port_ptr) {
                    port_ptr++; // pula a vírgula
                } else {
                    break; // não há mais portas
                }
            }
        }

        while (pos + 1024 > cap) {
            cap *= 2;
            char *nbuf = realloc(buf, cap);
            if (!nbuf) { free(buf); *out_json = NULL; return; }
            buf = nbuf;
        }

        char host_json[2048];
        snprintf(host_json, sizeof(host_json),
                "{ \"ip\": \"%s\", \"services\": {%s} }",
                ip, strlen(services) ? services : "");

        if (!first_host) buf[pos++] = ',';
        first_host = 0;
        strcpy(buf + pos, host_json);
        pos += strlen(host_json);
    }

    strcpy(buf + pos, "] }");
    *out_json = buf;
}

// 4. NSE SCRIPTS (vuln, brute, scripts)
void parse_nse_scripts(FILE *fp, char **out_json) {
    char line[1024];
    size_t cap = 8192;
    char *buf = malloc(cap);
    if (!buf) { *out_json = NULL; return; }

    size_t pos = snprintf(buf, cap, "{ \"type\": \"nse\", \"scan_time\": %ld, \"results\": [", (long)time(NULL));
    int first_result = 1;

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\n")] = '\0';
        
        // Procura resultados de script
        if (strstr(line, "Script: ") || strstr(line, "| ") || strstr(line, "NSE: ")) {
            char script_name[128] = {0}, state[64] = {0}, details[512] = {0};
            
            if (sscanf(line, "Script: %127s", script_name) == 1 ||
                sscanf(line, "| %127s", script_name) == 1 ||
                sscanf(line, "NSE: %127s", script_name) == 1) {
                
                // Extrai estado (VULNERABLE, SAFE, etc)
                if (strstr(line, "VULNERABLE")) strcpy(state, "VULNERABLE");
                else if (strstr(line, "SAFE")) strcpy(state, "SAFE");
                
                // Detalhes
                strncpy(details, line, sizeof(details)-1);
                
                while (pos + 1024 > cap) {
                    cap *= 2;
                    char *nbuf = realloc(buf, cap);
                    if (!nbuf) { free(buf); *out_json = NULL; return; }
                    buf = nbuf;
                }

                char result_json[1024];
                snprintf(result_json, sizeof(result_json),
                        "{ \"script\": \"%s\", \"state\": \"%s\", \"details\": \"%s\" }",
                        script_name, state, details);

                if (!first_result) buf[pos++] = ',';
                first_result = 0;
                strcpy(buf + pos, result_json);
                pos += strlen(result_json);
            }
        }
    }

    strcpy(buf + pos, "] }");
    *out_json = buf;
}

// Registry de parsers
static struct {
    const char *name;
    parser_func_t func;
} parser_registry[] = {
    { "syn", parse_ports_basic },
    { "tcp", parse_ports_basic },
    { "udp", parse_ports_basic },
    { "ping", parse_ports_basic },
    { "os", parse_os_detection },
    { "version", parse_version_service },
    { "vuln", parse_nse_scripts },
    { "scripts", parse_nse_scripts },
    { "brute", parse_nse_scripts },
    { NULL, NULL }
};

parser_func_t get_parser(const char *scan_type) {
    for (int i = 0; parser_registry[i].name; i++) {
        if (strcmp(parser_registry[i].name, scan_type) == 0) {
            return parser_registry[i].func;
        }
    }
    return parse_ports_basic; // Fallback
}