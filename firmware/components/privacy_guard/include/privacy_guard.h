/*
 * PrivacyGuard – runs on every boot BEFORE any public communication starts.
 * Distinguishes: RUNTIME (verified on the device), BUILD (compile-time
 * configuration baked into this image) and ASSUMPTION (cannot be verified).
 * Never reports PASS for something it could not check.
 */
#pragma once
#include <stdbool.h>

typedef enum { PG_PASS = 0, PG_FAIL, PG_UNKNOWN } pg_result_t;
typedef enum { PG_RUNTIME = 0, PG_BUILD, PG_ASSUMPTION } pg_kind_t;

typedef struct {
    const char *id;
    pg_kind_t kind;
    bool critical;     /* critical in the production profile */
    pg_result_t result;
    char detail[40];
} pg_check_t;

#define PG_MAX_CHECKS 24

typedef struct {
    pg_check_t checks[PG_MAX_CHECKS];
    int n;
    int fails, unknowns, critical_blockers;
    bool production;
    bool allow_public; /* false -> public chat service must not start */
} pg_report_t;

void privacy_guard_run(pg_report_t *r);
/* print a minimal, user-data-free report on the console */
void privacy_guard_print(const pg_report_t *r);
