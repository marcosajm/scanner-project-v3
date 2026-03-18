#ifndef PARSERS_H
#define PARSERS_H

#include <stdio.h>

// Tipos de parser
typedef void (*parser_func_t)(FILE *fp, char **json_out);

// Registry
extern parser_func_t get_parser(const char *scan_type);

// Parsers disponíveis
void parse_ports_basic(FILE *fp, char **json);
void parse_os_detection(FILE *fp, char **json);
void parse_version_service(FILE *fp, char **json);
void parse_nse_scripts(FILE *fp, char **json);

#endif