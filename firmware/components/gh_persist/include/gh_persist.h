/*
 * Central persistence interface with an explicit ALLOWLIST.
 * The only module permitted to write to flash (NVS namespace "gh").
 * Communication modules never get flash write access – they hand data to
 * main.c which decides whether it is persistable (Stable Identity Mode).
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum {
    GH_K_ID_ED = 0,   /* Ed25519 server identity (64 B)            */
    GH_K_ID_X,        /* X25519 Noise static key (32 B)            */
    GH_K_NAME,        /* server name                               */
    GH_K_MEMBERS,     /* minimal membership / revocation list      */
    GH_K_WIFI,        /* explicitly remembered Wi-Fi profiles      */
    GH_K_LEGACY_GW_URL,   /* removed gateway transport; erased at boot */
    GH_K_LEGACY_GW_TOKEN, /* removed gateway transport; erased at boot */
    GH_K_MODE,        /* identity / membership mode flags          */
    GH_K_PROV_PW,     /* operator setup password (BLE/AP sec2)     */
    /* ---- Owner Unlock (vault) ---- */
    GH_K_DEV_SEC,     /* device half of the vault KEK (32 B)       */
    GH_K_UNLOCK_X,    /* device unlock static key (X25519, 32 B)   */
    GH_K_ID_PUB,      /* public identity ed_pk||x_pk (64 B)        */
    GH_K_OWNER_PK,    /* owner unlock key (public, 32 B)           */
    GH_K_RECOVERY_PK, /* optional offline recovery key (public)    */
    GH_K_SEALED,      /* sealed secrets bundle (ciphertext)        */
    GH_K_WRAP_OWNER,  /* DEK wrapped for the owner                 */
    GH_K_WRAP_REC,    /* DEK wrapped for the recovery key          */
    GH_K_TUNNEL,      /* pub/sub tunnel mode + broker/relay list   */
    GH_K_NTFY,        /* optional push config (only when unsealed) */
    GH_K_OPTS,        /* group rules set by the owner (1 B flags)  */
    GH_K_COUNT
} gh_pkey_t;

/* mode flags */
#define GH_MODE_EPHEMERAL_IDENTITY   0x01
#define GH_MODE_EPHEMERAL_MEMBERSHIP 0x02
#define GH_MODE_AUTOMATIC            0x04 /* owner explicitly declined Owner Unlock */

/* group rule flags (GH_K_OPTS) */
#define GH_OPT_MAILBOX 0x01 /* hub keeps offline messages for absent members */

bool gh_persist_exists(gh_pkey_t k);

esp_err_t gh_persist_init(void);
esp_err_t gh_persist_get(gh_pkey_t k, void *buf, size_t *len);
esp_err_t gh_persist_set(gh_pkey_t k, const void *buf, size_t len);
esp_err_t gh_persist_erase(gh_pkey_t k);
/* factory reset: erases the whole "gh" namespace and the nvs partition */
esp_err_t gh_persist_factory_reset(void);
/* instrumentation: number of flash writes since boot (all keys) */
uint32_t gh_persist_write_count(void);
const char *gh_persist_key_name(gh_pkey_t k);
/* scan all NVS namespaces; returns number of entries outside the allowlist */
int gh_persist_foreign_entries(char *first_ns, size_t cap);
