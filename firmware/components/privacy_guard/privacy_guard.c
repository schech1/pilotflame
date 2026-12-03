#include "privacy_guard.h"

#include <stdio.h>
#include <string.h>
#include "esp_app_desc.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_flash_encrypt.h"
#include "esp_heap_caps.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_secure_boot.h"
#include "esp_chip_info.h"
#include "gh_persist.h"
#include "gh_kconfig.h"

static void add(pg_report_t *r, const char *id, pg_kind_t kind, bool critical, pg_result_t res, const char *detail)
{
    if (r->n >= PG_MAX_CHECKS) {
        return;
    }
    pg_check_t *c = &r->checks[r->n++];
    c->id = id;
    c->kind = kind;
    c->critical = critical;
    c->result = res;
    snprintf(c->detail, sizeof(c->detail), "%s", detail ? detail : "");
}

static pg_result_t b(bool ok) { return ok ? PG_PASS : PG_FAIL; }

void privacy_guard_run(pg_report_t *r)
{
    memset(r, 0, sizeof(*r));
#if CONFIG_GH_PROFILE_PRODUCTION
    r->production = true;
#endif
    char buf[40];

    /* ---- firmware identity ---- */
    const esp_app_desc_t *app = esp_app_get_description();
    snprintf(buf, sizeof(buf), "%s", app->version);
    add(r, "firmware_version", PG_RUNTIME, false, PG_PASS, buf);
    add(r, "security_profile", PG_BUILD, true, b(r->production == !!CONFIG_GH_PROFILE_PRODUCTION),
        r->production ? "production" : "development");

    /* ---- hardware security (runtime eFuse state) ---- */
    add(r, "secure_boot", PG_RUNTIME, true, b(esp_secure_boot_enabled()), esp_secure_boot_enabled() ? "enabled" : "disabled");
    add(r, "flash_encryption", PG_RUNTIME, true, b(esp_flash_encryption_enabled()),
        esp_flash_encryption_enabled() ? "enabled" : "disabled");
#if CONFIG_NVS_ENCRYPTION
    const esp_partition_t *keys = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS, NULL);
    add(r, "nvs_encryption", PG_RUNTIME, true, b(keys && keys->encrypted && esp_flash_encryption_enabled()),
        keys ? (keys->encrypted ? "keys partition encrypted" : "keys partition plain") : "no keys partition");
#else
    add(r, "nvs_encryption", PG_BUILD, true, PG_FAIL, "disabled in build");
#endif
#if CONFIG_IDF_TARGET_ESP32
    bool jtag_off = esp_efuse_read_field_bit(ESP_EFUSE_DISABLE_JTAG);
    bool dl_off = esp_efuse_read_field_bit(ESP_EFUSE_UART_DOWNLOAD_DIS);
#elif CONFIG_IDF_TARGET_ESP32S3
    bool jtag_off = esp_efuse_read_field_bit(ESP_EFUSE_DIS_PAD_JTAG) && esp_efuse_read_field_bit(ESP_EFUSE_DIS_USB_JTAG);
    bool dl_off = esp_efuse_read_field_bit(ESP_EFUSE_ENABLE_SECURITY_DOWNLOAD) || esp_efuse_read_field_bit(ESP_EFUSE_DIS_DOWNLOAD_MODE);
#else
    bool jtag_off = false, dl_off = false;
#endif
    add(r, "jtag_disabled", PG_RUNTIME, true, b(jtag_off), jtag_off ? "efuse" : "jtag available");
    add(r, "uart_download_restricted", PG_RUNTIME, true, b(dl_off), dl_off ? "efuse" : "rom download open");

    /* chip revision (ESP32 Secure Boot V2 needs rev >= 3.0, fault-injection fixes) */
    esp_chip_info_t ci;
    esp_chip_info(&ci);
    snprintf(buf, sizeof(buf), "model %d rev %d.%d", ci.model, ci.revision / 100, ci.revision % 100);
#if CONFIG_IDF_TARGET_ESP32
    add(r, "chip_revision", PG_RUNTIME, true, b(ci.revision >= 300), buf);
#else
    add(r, "chip_revision", PG_RUNTIME, false, PG_PASS, buf);
#endif

    /* ---- logging / dumps (build-time configuration of THIS image) ---- */
#if CONFIG_ESP_COREDUMP_ENABLE_TO_NONE
    add(r, "coredump_disabled", PG_BUILD, true, PG_PASS, "none");
#else
    add(r, "coredump_disabled", PG_BUILD, true, PG_FAIL, "coredump enabled");
#endif
#if CONFIG_LOG_DEFAULT_LEVEL_NONE && CONFIG_BOOTLOADER_LOG_LEVEL_NONE
    add(r, "logs_disabled", PG_BUILD, true, PG_PASS, "app+bootloader none");
#else
    add(r, "logs_disabled", PG_BUILD, true, PG_FAIL, "log output enabled");
#endif
#if CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT
    add(r, "panic_silent", PG_BUILD, true, PG_PASS, "silent reboot");
#else
    add(r, "panic_silent", PG_BUILD, true, PG_FAIL, "panic prints registers");
#endif
#if CONFIG_ESP_WIFI_NVS_ENABLED
    add(r, "wifi_ram_storage", PG_BUILD, true, PG_FAIL, "wifi nvs enabled");
#else
    add(r, "wifi_ram_storage", PG_BUILD, true, PG_PASS, "driver nvs off");
#endif
#if CONFIG_ESP_TLS_INSECURE || CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY
    add(r, "tls_verification", PG_BUILD, true, PG_FAIL, "insecure tls");
#elif CONFIG_MBEDTLS_CERTIFICATE_BUNDLE && CONFIG_MBEDTLS_HAVE_TIME_DATE
    add(r, "tls_verification", PG_BUILD, true, PG_PASS, "bundle+time checks");
#else
    add(r, "tls_verification", PG_BUILD, true, PG_FAIL, "no ca bundle/time");
#endif

    /* ---- partitions: allowlist, no filesystem / coredump / data store ---- */
    int bad = 0;
    char first_bad[17] = "";
    esp_partition_iterator_t it = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, NULL);
    for (; it; it = esp_partition_next(it)) {
        const esp_partition_t *p = esp_partition_get(it);
        bool ok = (p->type == ESP_PARTITION_TYPE_APP) ||
                  (p->type == ESP_PARTITION_TYPE_DATA &&
                   (p->subtype == ESP_PARTITION_SUBTYPE_DATA_NVS || p->subtype == ESP_PARTITION_SUBTYPE_DATA_OTA ||
                    p->subtype == ESP_PARTITION_SUBTYPE_DATA_PHY || p->subtype == ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS));
        if (p->type == ESP_PARTITION_TYPE_DATA && p->subtype == ESP_PARTITION_SUBTYPE_DATA_NVS && strcmp(p->label, "nvs") != 0) {
            ok = false; /* only the one allowlisted NVS partition */
        }
        if (!ok) {
            if (!bad) {
                strlcpy(first_bad, p->label, sizeof(first_bad));
            }
            bad++;
        }
    }
    esp_partition_iterator_release(it);
    snprintf(buf, sizeof(buf), bad ? "unexpected: %s" : "allowlist ok", first_bad);
    add(r, "partitions", PG_RUNTIME, true, b(bad == 0), buf);

    /* ---- NVS content: only allowlisted keys in namespace "gh" ---- */
    char ns[16] = "";
    int foreign = gh_persist_foreign_entries(ns, sizeof(ns));
    snprintf(buf, sizeof(buf), foreign ? "%d foreign (ns %s)" : "allowlist ok", foreign, ns);
    add(r, "nvs_allowlist", PG_RUNTIME, true, b(foreign == 0), buf);

    /* ---- Owner Unlock / sealed secrets (stolen-device protection) ---- */
    bool sealed = gh_persist_exists(GH_K_SEALED);
    bool plain = gh_persist_exists(GH_K_ID_ED) || gh_persist_exists(GH_K_ID_X) || gh_persist_exists(GH_K_MEMBERS) ||
                 gh_persist_exists(GH_K_WIFI) || gh_persist_exists(GH_K_LEGACY_GW_TOKEN) || gh_persist_exists(GH_K_NTFY);
    uint8_t mode = 0;
    size_t ml = 1;
    gh_persist_get(GH_K_MODE, &mode, &ml);
    if (sealed) {
        bool complete = gh_persist_exists(GH_K_WRAP_OWNER) && gh_persist_exists(GH_K_OWNER_PK) &&
                        gh_persist_exists(GH_K_DEV_SEC) && gh_persist_exists(GH_K_UNLOCK_X) && gh_persist_exists(GH_K_ID_PUB);
        add(r, "owner_unlock", PG_RUNTIME, true, b(!plain && complete),
            plain ? "plaintext secret left in flash" : (complete ? "sealed, locked boot" : "vault incomplete"));
    } else if (mode & GH_MODE_AUTOMATIC) {
        /* explicit owner decision; visible, but not a blocker */
        add(r, "owner_unlock", PG_RUNTIME, false, PG_FAIL, "AUTOMATIC: stolen device starts");
    } else if (!plain) {
        add(r, "owner_unlock", PG_RUNTIME, false, PG_UNKNOWN, "not provisioned yet");
    } else {
        add(r, "owner_unlock", PG_RUNTIME, false, PG_FAIL, "secrets not sealed yet");
    }

    /* ---- PSRAM: secrets are never placed there; encryption state per chip ---- */
#if CONFIG_SPIRAM
#if CONFIG_IDF_TARGET_ESP32S3
    add(r, "psram_encryption", PG_RUNTIME, true, b(esp_flash_encryption_enabled()),
        esp_flash_encryption_enabled() ? "encrypted with flash key" : "PSRAM plaintext");
#else
    add(r, "psram_encryption", PG_ASSUMPTION, false, PG_UNKNOWN, "verify for this chip");
#endif
#else
    add(r, "psram_encryption", PG_BUILD, false, PG_PASS, "no PSRAM in use");
#endif

    /* ---- RNG sanity (not a statistical proof; see THREAT_MODEL.md) ---- */
    uint32_t a[8];
    esp_fill_random(a, sizeof(a));
    bool rng_ok = true;
    for (int i = 0; i < 8; i++) {
        for (int j = i + 1; j < 8; j++) {
            if (a[i] == a[j]) {
                rng_ok = false;
            }
        }
        if (a[i] == 0 || a[i] == 0xFFFFFFFF) {
            rng_ok = false;
        }
    }
    add(r, "rng_sanity", PG_RUNTIME, true, b(rng_ok), rng_ok ? "ok" : "stuck output");
    add(r, "rng_entropy_source", PG_ASSUMPTION, false, PG_UNKNOWN, "RF on => TRNG (IDF doc)");

    /* ---- memory ---- */
    size_t internal = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    snprintf(buf, sizeof(buf), "%u B internal free", (unsigned)internal);
    add(r, "ram_reserve", PG_RUNTIME, true, b(internal >= 60 * 1024), buf);
#if CONFIG_SPIRAM
    add(r, "psram_protection", PG_ASSUMPTION, false, PG_UNKNOWN, "PSRAM not used for keys");
#endif
    add(r, "ram_remanence", PG_ASSUMPTION, false, PG_UNKNOWN, "RAM not guaranteed wiped");

    for (int i = 0; i < r->n; i++) {
        pg_check_t *c = &r->checks[i];
        if (c->result == PG_FAIL) {
            r->fails++;
        } else if (c->result == PG_UNKNOWN) {
            r->unknowns++;
        }
        /* fail closed: critical checks must PASS (UNKNOWN is not enough) */
        if (c->critical && c->result != PG_PASS) {
            r->critical_blockers++;
        }
    }
    r->allow_public = r->production ? (r->critical_blockers == 0) : true;
}

void privacy_guard_print(const pg_report_t *r)
{
    static const char *res[] = {"PASS", "FAIL", "UNKNOWN"};
    static const char *kind[] = {"runtime", "build", "assumption"};
    printf("GH:PRIVACYGUARD profile=%s checks=%d fail=%d unknown=%d blockers=%d public=%s\n",
           r->production ? "production" : "development", r->n, r->fails, r->unknowns,
           r->critical_blockers, r->allow_public ? "allowed" : "BLOCKED");
    for (int i = 0; i < r->n; i++) {
        const pg_check_t *c = &r->checks[i];
        printf("GH:PG %-7s %-24s [%s%s] %s\n", res[c->result], c->id, kind[c->kind],
               c->critical ? ",critical" : "", c->detail);
    }
}
