#include "gh_persist.h"

#include <string.h>
#include "nvs.h"
#include "nvs_flash.h"

#define NS "gh"

static const struct {
    const char *key;
    size_t max;
} ALLOW[GH_K_COUNT] = {
    [GH_K_ID_ED] = {"id_ed", 64},
    [GH_K_ID_X] = {"id_x", 32},
    [GH_K_NAME] = {"name", 25},
    [GH_K_MEMBERS] = {"members", 5 + 20 * (32 + 1 + 4 + 1 + 24)},
    [GH_K_WIFI] = {"wifi", 1 + 3 * (33 + 65)},
    [GH_K_LEGACY_GW_URL] = {"gw_url", 160},   /* removed gateway: erased at boot */
    [GH_K_LEGACY_GW_TOKEN] = {"gw_tok", 96},
    [GH_K_MODE] = {"mode", 1},
    [GH_K_PROV_PW] = {"prov_pw", 17},
    [GH_K_DEV_SEC] = {"dev_sec", 32},
    [GH_K_UNLOCK_X] = {"unl_x", 32},
    [GH_K_ID_PUB] = {"id_pub", 64},
    [GH_K_OWNER_PK] = {"own_pk", 32},
    [GH_K_RECOVERY_PK] = {"rec_pk", 32},
    [GH_K_SEALED] = {"sealed", 4096},
    [GH_K_WRAP_OWNER] = {"wrap_o", 72},
    [GH_K_WRAP_REC] = {"wrap_r", 72},
    [GH_K_TUNNEL] = {"tun", 264},
    [GH_K_NTFY] = {"ntfy", 417},
    [GH_K_OPTS] = {"opts", 1},
};


static nvs_handle_t s_h;
static uint32_t s_writes;

bool gh_persist_exists(gh_pkey_t k)
{
    size_t l = 0;
    return k < GH_K_COUNT && nvs_get_blob(s_h, ALLOW[k].key, NULL, &l) == ESP_OK;
}

esp_err_t gh_persist_init(void)
{
    esp_err_t e = nvs_flash_init();
    if (e == ESP_ERR_NVS_NO_FREE_PAGES || e == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        e = nvs_flash_init();
    }
    if (e != ESP_OK) {
        return e;
    }
    return nvs_open(NS, NVS_READWRITE, &s_h);
}

const char *gh_persist_key_name(gh_pkey_t k)
{
    return (k < GH_K_COUNT) ? ALLOW[k].key : "?";
}

esp_err_t gh_persist_get(gh_pkey_t k, void *buf, size_t *len)
{
    if (k >= GH_K_COUNT) {
        return ESP_ERR_INVALID_ARG;
    }
    return nvs_get_blob(s_h, ALLOW[k].key, buf, len);
}

esp_err_t gh_persist_set(gh_pkey_t k, const void *buf, size_t len)
{
    if (k >= GH_K_COUNT || len > ALLOW[k].max) {
        return ESP_ERR_INVALID_ARG; /* not on the allowlist / too large */
    }
    /* avoid needless flash wear: skip identical value */
    static uint8_t cur[2048]; /* static: avoid large stack use */
    size_t cl = sizeof(cur);
    if (len <= sizeof(cur) && nvs_get_blob(s_h, ALLOW[k].key, cur, &cl) == ESP_OK && cl == len &&
        memcmp(cur, buf, len) == 0) {
        memset(cur, 0, sizeof(cur));
        return ESP_OK;
    }
    memset(cur, 0, sizeof(cur));
    esp_err_t e = nvs_set_blob(s_h, ALLOW[k].key, buf, len);
    if (e == ESP_OK) {
        e = nvs_commit(s_h);
        s_writes++;
    }
    return e;
}

esp_err_t gh_persist_erase(gh_pkey_t k)
{
    if (k >= GH_K_COUNT) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t e = nvs_erase_key(s_h, ALLOW[k].key);
    if (e == ESP_OK) {
        s_writes++;
        nvs_commit(s_h);
    }
    return e;
}

esp_err_t gh_persist_factory_reset(void)
{
    nvs_erase_all(s_h);
    nvs_commit(s_h);
    nvs_close(s_h);
    nvs_flash_deinit();
    /* erases every NVS page (logical erase of flash sectors; see docs/HARDWARE.md
     * for the physical limits of flash erasure) */
    return nvs_flash_erase();
}

uint32_t gh_persist_write_count(void)
{
    return s_writes;
}

int gh_persist_foreign_entries(char *first_ns, size_t cap)
{
    int foreign = 0;
    nvs_iterator_t it = NULL;
    esp_err_t e = nvs_entry_find(NVS_DEFAULT_PART_NAME, NULL, NVS_TYPE_ANY, &it);
    while (e == ESP_OK) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        bool ok = false;
        if (strcmp(info.namespace_name, NS) == 0) {
            for (int i = 0; i < GH_K_COUNT; i++) {
                if (strcmp(info.key, ALLOW[i].key) == 0) {
                    ok = true;
                }
            }
        }
        if (!ok) {
            if (foreign == 0 && first_ns) {
                strlcpy(first_ns, info.namespace_name, cap);
            }
            foreign++;
        }
        e = nvs_entry_next(&it);
    }
    nvs_release_iterator(it);
    return foreign;
}
