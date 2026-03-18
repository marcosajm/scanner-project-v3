#ifndef DB_H
#define DB_H

#include <time.h>

int db_init(const char *path);

// cria tabela se não existir
int db_migrate(void);

// insere um novo scan e devolve id
int db_insert_scan(const char *target, time_t start_time);

// atualiza fim + estado
int db_update_scan_state(int id, const char *state, time_t end_time);

// grava resultado JSON
int db_save_result(int id, const char *json);

// carrega info de um scan para a struct
int db_get_scan(int id, char *target_out, int target_len,
                char *state_out, int state_len,
                time_t *start_time, time_t *end_time);

// carrega resultado JSON (retorna malloc, tu dá free depois)
char *db_get_result(int id);

// devolve JSON com lista de scans (id, target, state, times)
char *db_list_scans_json(void);

#endif