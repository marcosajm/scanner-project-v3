// scan.h
#ifndef SCAN_H
#define SCAN_H

#include <time.h>
#include <stdio.h>  // para FILE * em parse_nmap_grepable

typedef enum {
    SCAN_STATE_PENDING = 0,
    SCAN_STATE_RUNNING,
    SCAN_STATE_DONE,
    SCAN_STATE_ERROR
} scan_state_t;

typedef struct {
    int id;
    char target[256];
    char scan_type[32];  // "syn", "tcp", "udp", "ping", "aggressive"
    char ports[128];     // "80,443", "1-1024", etc.
    char timing[8];      // "T0", "T1", ..., "T5"
    scan_state_t state;
    time_t start_time;
    time_t end_time;
} scan_job_t;

void scan_init(void);
int scan_create_with_params(const char *target, const char *scan_type,
                           const char *ports, const char *timing);
int scan_get(int id, scan_job_t *out);
const char *scan_get_result_json(int id);
char *scan_list_jobs_json(void);

extern scan_job_t current_job_debug;

#endif