/*
 * Pilotflame hub core: membership, Noise sessions, session leases, encrypted relay.
 *
 * Platform independent and single threaded: all gh_hub_* functions must be
 * called from the same task (firmware: hub task; host: tests).
 * Holds ALL communication state in RAM only. The only data it hands back for
 * persistence is the member list (via gh_platform_t.persist_members), and only
 * if the platform provides that callback (Stable Identity Mode).
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- hard limits (verifiable, see docs/LIMITS.md) ---- */
#define GH_MAX_MEMBERS 20
#define GH_MAX_SESSIONS 24
#define GH_MAX_INVITES 8
#define GH_MAX_PENDING 4
#define GH_MAX_FRAME_IN 2048      /* max link frame accepted from a client */
#define GH_MAX_FRAME_OUT 4096     /* max link frame produced by the hub   */
#define GH_MAX_FWD_B64 1400       /* max opaque relay payload (base64url) */
#define GH_NAME_MAX 24
#define GH_LEASE_TTL_MS 15000
#define GH_HEARTBEAT_MS 5000
#define GH_HS_TIMEOUT_MS 10000
#define GH_IDLE_TIMEOUT_MS 10000  /* no lease request (heartbeat 2 s local, 4 s relay) -> close, contact shows offline */
#define GH_GUEST_TIMEOUT_MS 60000 /* unauthenticated sessions (join/approval) */
#define GH_RATE_PER_S 20          /* messages per second per session      */
#define GH_RATE_BURST 40
#define GH_HS_RATE_PER_S 4        /* new handshakes per second (global)   */
#define GH_HS_RATE_BURST 8
#define GH_PROTOCOL_VERSION 1

/* offline mailbox: RAM only, lost when the hub loses power */
#define GH_PREKEYS 5                  /* one-time prekeys held per member      */
#define GH_MBOX_PER_MEMBER 10         /* queued messages per recipient          */
#define GH_MBOX_BYTES 16384           /* total queued ciphertext                */
#define GH_MBOX_TTL_MS (24ULL * 3600 * 1000)
#define GH_MBOX_PER_LEASE 2           /* queued messages handed over per lease */
#define GH_PUSH_URL_MAX 128           /* member's ntfy topic URL (RAM only)     */
#define GH_PUSH_GAP_MS 60000          /* at most one push per member per minute */

/* link frame types (client <-> hub, also used peer <-> peer inside relay) */
#define GH_F_HS1 0x01
#define GH_F_HS2 0x02
#define GH_F_DATA 0x03
#define GH_F_ERR 0x7F

typedef enum {
    GH_TR_LOCAL = 0,   /* local WebSocket server on the ESP32 (LAN / own AP) */
    /* 1 was the removed gateway transport; kept free for wire compatibility */
    GH_TR_RELAY = 2,   /* pub/sub tunnel (MQTT broker / Nostr relay)          */
    GH_TR_COUNT
} gh_transport_t;

typedef enum {
    GH_ROLE_MEMBER = 0,
    GH_ROLE_OWNER = 1,
} gh_role_t;

typedef enum {
    GH_EV_SESSIONS = 1,     /* number of authenticated sessions changed (arg = count) */
    GH_EV_CLAIM_CODE = 2,   /* new claim code available (no owner yet)             */
    GH_EV_CLAIMED = 3,      /* device got an owner                                  */
    GH_EV_MEMBERS = 4,      /* member list changed (arg = member count)            */
    GH_EV_SECURITY = 5,     /* rate limit / lockout triggered (no user data)       */
} gh_event_t;

typedef struct {
    uint64_t (*now_ms)(void);                       /* monotonic milliseconds */
    void (*random)(void *buf, size_t len);          /* CSPRNG */
    int (*send)(uint8_t transport, uint32_t conn, const uint8_t *data, size_t len);
    void (*close)(uint8_t transport, uint32_t conn);
    /* optional: NULL = Ephemeral membership mode (nothing persisted) */
    int (*persist_members)(const uint8_t *blob, size_t len);
    /* optional: owner admin request (JSON text, "t" = "cfg" | "seal"), only
     * called for the OWNER on GH_TR_LOCAL. owner_pk = owner's static key.
     * Returns a malloc'd JSON object (with "t") that is sent back, or NULL. */
    char *(*admin)(const char *json, size_t len, const uint8_t owner_pk[32]);
    void (*event)(gh_event_t ev, uint32_t arg);
    /* optional: boards without a display have no claim code to read; true
     * while someone has just pressed the device's button (physical presence),
     * which then authorizes the local owner claim instead of the code. */
    bool (*presence)(void);
    /* optional: send a content-free "new message" push to this ntfy topic URL.
     * Called on the hub task: must only queue the work. */
    void (*push)(const char *url);
} gh_platform_t;

typedef struct {
    uint8_t ed_sk[64]; /* Ed25519 signing key (libsodium format, seed||pk) */
    uint8_t ed_pk[32];
    uint8_t x_sk[32];  /* X25519 Noise static key */
    uint8_t x_pk[32];
    char name[GH_NAME_MAX + 1];
} gh_identity_t;

/* instance id = first 16 bytes of SHA-256("Pilotflame-Instance-v1" || ed_pk) */
void gh_instance_id(const uint8_t ed_pk[32], uint8_t out[16]);

/* Initialise. members_blob may be NULL. boot_id: 16 fresh random bytes. */
int gh_hub_init(const gh_platform_t *p, const gh_identity_t *id,
                const uint8_t *members_blob, size_t blob_len);

void gh_hub_on_open(uint8_t transport, uint32_t conn);
void gh_hub_on_frame(uint8_t transport, uint32_t conn, const uint8_t *data, size_t len);
void gh_hub_on_close(uint8_t transport, uint32_t conn);
/* drop every session of a transport (e.g. relay connection lost) */
void gh_hub_drop_transport(uint8_t transport);
/* call every ~1 s */
void gh_hub_tick(void);
/* wipe all sessions, keys and invites (shutdown / factory reset) */
void gh_hub_shutdown(void);

/* replace the member list (migration import); persists */
int gh_hub_import_members(const uint8_t *blob, size_t len);
/* recovery: remove the (lost) owner, close its sessions, force re-key and
 * show a fresh claim code; a new owner must claim locally (physical access) */
void gh_hub_reset_owner(void);
/* update the advertised server name at runtime */
void gh_hub_set_name(const char *name);
/* Authenticated members receive this subscription URL with their roster.
 * Call on the hub task; pass empty/NULL when disabled. No publish tokens here. */
void gh_hub_set_ntfy(const char *url);
/* Group rule: offline messages on/off (announced in the roster). Turning it
 * off drops every queued message and prekey. Call on the hub task. */
void gh_hub_set_mailbox(bool on);
bool gh_hub_mailbox(void);

/* status (no user data) */
int gh_hub_session_count(void);
int gh_hub_member_count(void);
/* peer frames the hub relayed (count, base64 payload bytes); diagnostics only */
void gh_hub_fwd_stats(uint32_t *frames, uint32_t *bytes);
/* queued offline messages (count, base64 bytes); diagnostics only */
void gh_hub_mbox_stats(uint32_t *count, uint32_t *bytes);
bool gh_hub_has_owner(void);
/* Authenticated physical setup (Security 2) only, called on the hub task.
 * Retries with the same owner key are idempotent; another owner is never replaced. */
int gh_hub_setup_claim(const uint8_t owner_pk[32], const char *code, const char *name);
/* returns current 6-digit claim code or NULL if device already has an owner */
const char *gh_hub_claim_code(void);
const uint8_t *gh_hub_boot_id(void);
const uint8_t *gh_hub_instance(void);

#ifdef __cplusplus
}
#endif
