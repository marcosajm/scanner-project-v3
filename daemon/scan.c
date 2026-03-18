#define _GNU_SOURCE
#include "scan.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define MAX_JOBS 128

typedef struct {
    scan_job_t job;
    char *result_json;
    int in_use;
} job_entry_t;

static job_entry_t jobs[MAX_JOBS];
static int next_id = 1;
static pthread_mutex_t jobs_mutex = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    int id;
    char target[256];
    char scan_type[32];
    char ports[128];
    char timing[8];
} scan_thread_arg_t;

// 🔧 DECLARAÇÕES ANTES DO USO
static void build_nmap_cmd(char *buf, size_t buflen,
                          const char *target, const char *scan_type,
                          const char *ports, const char *timing);

static void parse_nmap_grepable(FILE *fp, char **out_json);

void scan_init(void) {
    pthread_mutex_lock(&jobs_mutex);
    memset(jobs, 0, sizeof(jobs));
    next_id = 1;
    pthread_mutex_unlock(&jobs_mutex);
}

static job_entry_t *find_job_locked(int id) {
    for (int i = 0; i < MAX_JOBS; i++) {
        if (jobs[i].in_use && jobs[i].job.id == id) {
            return &jobs[i];
        }
    }
    return NULL;
}

int scan_get(int id, scan_job_t *out) {
    pthread_mutex_lock(&jobs_mutex);
    job_entry_t *e = find_job_locked(id);
    if (!e) {
        pthread_mutex_unlock(&jobs_mutex);
        return -1;
    }
    *out = e->job;
    pthread_mutex_unlock(&jobs_mutex);
    return 0;
}

const char *scan_get_result_json(int id) {
    pthread_mutex_lock(&jobs_mutex);
    job_entry_t *e = find_job_locked(id);
    const char *ptr = (e && e->result_json) ? e->result_json : NULL;
    pthread_mutex_unlock(&jobs_mutex);
    return ptr;
}

char *scan_list_jobs_json(void) {
    pthread_mutex_lock(&jobs_mutex);
    
    size_t cap = 4096;
    char *buf = malloc(cap);
    if (!buf) {
        pthread_mutex_unlock(&jobs_mutex);
        return NULL;
    }
    
    size_t pos = 0;
    pos += snprintf(buf + pos, cap - pos, "{ \"scans\": [");
    
    int first = 1;
    for (int i = 0; i < MAX_JOBS; i++) {
        if (!jobs[i].in_use) continue;
        scan_job_t *j = &jobs[i].job;
        
        if (!first) {
            buf[pos++] = ',';
        }
        first = 0;
        
        char state[16];
        switch (j->state) {
            case SCAN_STATE_PENDING: strcpy(state, "pending"); break;
            case SCAN_STATE_RUNNING: strcpy(state, "running"); break;
            case SCAN_STATE_DONE: strcpy(state, "done"); break;
            default: strcpy(state, "error");
        }
        
        size_t need = pos + 512;
        if (need > cap) {
            cap = need * 2;
            char *nbuf = realloc(buf, cap);
            if (!nbuf) {
                free(buf);
                pthread_mutex_unlock(&jobs_mutex);
                return NULL;
            }
            buf = nbuf;
        }
        
        pos += snprintf(buf + pos, cap - pos,
                       "{ \"id\": %d, \"target\": \"%s\", \"scan_type\": \"%s\", "
                       "\"ports\": \"%s\", \"timing\": \"%s\", "
                       "\"state\": \"%s\", \"start_time\": %ld, \"end_time\": %ld }",
                       j->id, j->target, j->scan_type, j->ports, j->timing,
                       state, (long)j->start_time, (long)j->end_time);
    }
    
    pos += snprintf(buf + pos, cap - pos, "] }");
    pthread_mutex_unlock(&jobs_mutex);
    return buf;
}

static void *scan_thread_fn(void *arg) {
    scan_thread_arg_t *info = (scan_thread_arg_t *)arg;
    if (!info || !info->target[0]) {
        if (info) free(info);
        return NULL;
    }

    int id = info->id;
    fprintf(stderr, "DEBUG THREAD %d: target=%s type=%s\n", 
            id, info->target, info->scan_type);

    // ✅ CÓPIA LOCAL - EVITA RACE CONDITION com popen()
    char cmd[1024] = {0};
    char target[256], scan_type[32], ports[128], timing[8];
    strncpy(target, info->target, sizeof(target) - 1);
    strncpy(scan_type, info->scan_type, sizeof(scan_type) - 1);
    strncpy(ports, info->ports, sizeof(ports) - 1);
    strncpy(timing, info->timing, sizeof(timing) - 1);
    
    free(info);  // ✅ SEGURO: cópia já feita

    // Marca como RUNNING
    pthread_mutex_lock(&jobs_mutex);
    job_entry_t *e = find_job_locked(id);
    if (!e) {
        pthread_mutex_unlock(&jobs_mutex);
        return NULL;
    }
    e->job.state = SCAN_STATE_RUNNING;
    pthread_mutex_unlock(&jobs_mutex);

    // Executa nmap
    build_nmap_cmd(cmd, sizeof(cmd), target, scan_type, ports, timing);
    fprintf(stderr, "DEBUG CMD: %s\n", cmd);

    FILE *fp = popen(cmd, "r");
    if (!fp) {
        fprintf(stderr, "DEBUG: popen falhou para job %d\n", id);
        pthread_mutex_lock(&jobs_mutex);
        e = find_job_locked(id);
        if (e) {
            e->job.state = SCAN_STATE_ERROR;
            e->job.end_time = time(NULL);
        }
        pthread_mutex_unlock(&jobs_mutex);
        return NULL;
    }

    char *json = NULL;
    parse_nmap_grepable(fp, &json);
    int pclose_rc = pclose(fp);
    if (pclose_rc != 0) {
        fprintf(stderr, "DEBUG: pclose retornou %d para job %d\n", pclose_rc, id);
    }

    // Finaliza job
    pthread_mutex_lock(&jobs_mutex);
    e = find_job_locked(id);
    if (e && json) {
        free(e->result_json);
        e->result_json = json;
        e->job.state = SCAN_STATE_DONE;
        fprintf(stderr, "DEBUG: Scan %d concluído OK\n", id);
    } else if (e) {
        e->job.state = SCAN_STATE_ERROR;
        if (json) free(json);
        fprintf(stderr, "DEBUG: Scan %d erro no parsing\n", id);
    }
    if (e) e->job.end_time = time(NULL);
    pthread_mutex_unlock(&jobs_mutex);

    return NULL;
}

int scan_create_with_params(const char *target, const char *scan_type,
                           const char *ports, const char *timing) {
    pthread_mutex_lock(&jobs_mutex);

    int slot = -1;
    for (int i = 0; i < MAX_JOBS; i++) {
        if (!jobs[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&jobs_mutex);
        return -1;
    }

    job_entry_t *e = &jobs[slot];
    memset(e, 0, sizeof(*e));
    e->in_use = 1;
    e->job.id = next_id++;
    
    strncpy(e->job.target, target ? target : "192.168.1.0/24", sizeof(e->job.target) - 1);
    e->job.target[sizeof(e->job.target) - 1] = '\0';
    strncpy(e->job.scan_type, scan_type ? scan_type : "syn", sizeof(e->job.scan_type) - 1);
    e->job.scan_type[sizeof(e->job.scan_type) - 1] = '\0';
    strncpy(e->job.ports, ports ? ports : "", sizeof(e->job.ports) - 1);
    e->job.ports[sizeof(e->job.ports) - 1] = '\0';
    strncpy(e->job.timing, timing ? timing : "", sizeof(e->job.timing) - 1);
    e->job.timing[sizeof(e->job.timing) - 1] = '\0';
    
    e->job.state = SCAN_STATE_PENDING;
    e->job.start_time = time(NULL);
    e->job.end_time = 0;

    scan_thread_arg_t *arg = malloc(sizeof(scan_thread_arg_t));
    if (!arg) {
        e->in_use = 0;
        pthread_mutex_unlock(&jobs_mutex);
        return -1;
    }
    
    arg->id = e->job.id;
    strncpy(arg->target, e->job.target, sizeof(arg->target) - 1);
    strncpy(arg->scan_type, e->job.scan_type, sizeof(arg->scan_type) - 1);
    strncpy(arg->ports, e->job.ports, sizeof(arg->ports) - 1);
    strncpy(arg->timing, e->job.timing, sizeof(arg->timing) - 1);

    pthread_t th;
    if (pthread_create(&th, NULL, scan_thread_fn, arg) != 0) {
        e->in_use = 0;
        free(arg);
        pthread_mutex_unlock(&jobs_mutex);
        return -1;
    }
    pthread_detach(th);

    pthread_mutex_unlock(&jobs_mutex);
    return e->job.id;
}
static void build_nmap_cmd(char *buf, size_t buflen,
                          const char *target, const char *scan_type,
                          const char *ports, const char *timing) {
    buf[0] = '\0';
    
    // Base
    strncat(buf, "nmap -oG - ", buflen - strlen(buf) - 1);
    
    // Scan type
    if (scan_type && strlen(scan_type) > 0) {
        if (strcmp(scan_type, "syn") == 0) strncat(buf, "-sS ", buflen - strlen(buf) - 1);
        else if (strcmp(scan_type, "tcp") == 0) strncat(buf, "-sT ", buflen - strlen(buf) - 1);
        else if (strcmp(scan_type, "udp") == 0) strncat(buf, "-sU ", buflen - strlen(buf) - 1);
        else if (strcmp(scan_type, "ping") == 0) strncat(buf, "-sn ", buflen - strlen(buf) - 1);
        else if (strcmp(scan_type, "aggressive") == 0) strncat(buf, "-A ", buflen - strlen(buf) - 1);
    }
    
    // 🔥 PORTAS - SEM ESPAÇOS EXTRAS, VÍRGULAS PRESERVADAS
    if (ports && strlen(ports) > 0) {
        strncat(buf, "-p", buflen - strlen(buf) - 1);
        
        // Converte espaços para vírgulas E remove espaços extras
        char clean_ports[128] = {0};
        int j = 0;
        int last_was_space = 0;
        for (int i = 0; ports[i] && j < 127; i++) {
            if (ports[i] == ' ') {
                if (!last_was_space) {
                    clean_ports[j++] = ',';  // ESPAÇO → VÍRGULA
                    last_was_space = 1;
                }
            } else {
                clean_ports[j++] = ports[i];
                last_was_space = 0;
            }
        }
        clean_ports[j] = '\0';
        
        strncat(buf, clean_ports, buflen - strlen(buf) - 1);
        strncat(buf, " ", buflen - strlen(buf) - 1);
        
        fprintf(stderr, "DEBUG PORTAS: '%s' → '%s'\n", ports, clean_ports);
    }
    
    // Timing
    if (timing && strlen(timing) > 0) {
        strncat(buf, "-T", buflen - strlen(buf) - 1);
        strncat(buf, timing, buflen - strlen(buf) - 1);
        strncat(buf, " ", buflen - strlen(buf) - 1);
    }
    
    // Target final
    strncat(buf, target, buflen - strlen(buf) - 1);
    strncat(buf, " 2>/dev/null", buflen - strlen(buf) - 1);
    
    fprintf(stderr, "DEBUG CMD FINAL: %s\n", buf);
}
static void parse_nmap_grepable(FILE *fp, char **out_json) {
    if (!fp || !out_json) return;
    
    char line[1024];
    size_t cap = 8192;
    char *buf = malloc(cap);
    if (!buf) { *out_json = NULL; return; }

    size_t pos = snprintf(buf, cap, "{ \"scan_time\": %ld, \"hosts\": [", (long)time(NULL));
    int first_host = 1;

    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\n")] = '\0';
        if (strncmp(line, "Host: ", 6) != 0) continue;

        // Extrai IP
        char ip[64] = {0};
        if (sscanf(line, "Host: %63s", ip) != 1) continue;
        char *paren = strchr(ip, '(');
        if (paren) *paren = '\0';
        if (strlen(ip) < 7) continue;

        // ✅ PARSER MANUAL - SEM strtok_r()
        char ports_json[1024] = {0};
        int open_ports = 0;
        
        char *ports_start = strstr(line, "Ports: ");
        if (ports_start) {
            ports_start += 7;  // Skip "Ports: "
            
            // Procura TODAS as portas na linha
            char *search_pos = ports_start;
            while (search_pos && *search_pos && open_ports < 100) {
                // Pula espaços/tabs
                while (*search_pos && (*search_pos == ' ' || *search_pos == '\t')) 
                    search_pos++;
                
                if (!*search_pos) break;
                
                // Encontra primeiro dígito da porta
                char *port_start = search_pos;
                while (*port_start && !isdigit(*port_start)) 
                    port_start++;
                
                if (!*port_start || !isdigit(*port_start)) {
                    // Próxima porta (pula vírgula)
                    search_pos = strchr(search_pos, ',');
                    if (search_pos) search_pos++;
                    continue;
                }
                
                // Extrai número da porta
                int port_num = atoi(port_start);
                char *slash = strchr(search_pos, '/');
                
                // Verifica se é "open"
                if (slash && strncmp(slash + 1, "open", 4) == 0) {
                    if (strlen(ports_json) > 0) strcat(ports_json, ",");
                    char tmp[16];
                    snprintf(tmp, sizeof(tmp), "\"%d\"", port_num);
                    strcat(ports_json, tmp);
                    open_ports++;
                    
                    fprintf(stderr, "DEBUG: Host %s porta %d ABERTA\n", ip, port_num);
                }
                
                // Próxima porta
                search_pos = strchr(search_pos, ',');
                if (search_pos) search_pos++;
            }
        }

        // Buffer management
        while (pos + 512 > cap) {
            cap *= 2;
            char *nbuf = realloc(buf, cap);
            if (!nbuf) {
                free(buf);
                *out_json = NULL;
                return;
            }
            buf = nbuf;
        }

        // Monta JSON do host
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

    // Finaliza JSON
    while (pos + 4 > cap) {
        cap *= 2;
        char *nbuf = realloc(buf, cap);
        if (!nbuf) {
            free(buf);
            *out_json = NULL;
            return;
        }
        buf = nbuf;
    }
    
    memcpy(buf + pos, "] }", 3);
    buf[pos + 3] = '\0';
    *out_json = buf;
}