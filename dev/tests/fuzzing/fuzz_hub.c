/*
 * Random/structure-aware fuzzer for the hub parser (host, ASan + UBSan).
 *   1. raw random frames on random connections
 *   2. valid Noise handshake, then random / mutated JSON inside encrypted frames
 * Usage: fuzz_hub [iterations] [seed]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "gh_hub.h"
#include "gh_noise.h"
#include "gh_vault.h"
#include "gh_rendezvous.h"

static uint64_t t_ms = 1000;
static uint64_t now_ms(void) { return t_ms; }
static void rnd(void *b, size_t l) { randombytes_buf(b, l); }

static uint8_t last[8192];
static size_t last_len;
static int sendf(uint8_t tr, uint32_t c, const uint8_t *d, size_t l)
{
    (void)tr; (void)c;
    if (l > sizeof(last)) { fprintf(stderr, "oversized frame %zu\n", l); abort(); }
    memcpy(last, d, l); last_len = l;
    return 0;
}
static void closef(uint8_t tr, uint32_t c) { (void)tr; (void)c; }
static int persist(const uint8_t *b, size_t l) { (void)b; (void)l; return 0; }
static char *admin(const char *j, size_t l, const uint8_t *pk)
{
    (void)j; (void)l; (void)pk;
    /* no strdup: it is POSIX, hidden by glibc under -std=c11 */
    static const char ok[] = "{\"t\":\"ok\"}";
    char *r = malloc(sizeof(ok));
    if (r) memcpy(r, ok, sizeof(ok));
    return r;
}
static void ev(gh_event_t e, uint32_t a) { (void)e; (void)a; }

static const char *seeds[] = {
    "{\"t\":\"lease\",\"c\":\"AAAAAAAAAAAAAAAAAAAAAA\"}",
    "{\"t\":\"join\",\"tok\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"name\":\"x\"}",
    "{\"t\":\"claim\",\"code\":\"000000\",\"name\":\"\\u0000\\u00ff\"}",
    "{\"t\":\"fwd\",\"to\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"k\":\"p2p\",\"d\":\"AA\"}",
    "{\"t\":\"invite\",\"ttl\":1e308,\"appr\":true}",
    "{\"t\":\"revoke\",\"id\":[1,2,3]}",
    "{\"t\":\"roster\"}", "{\"t\":\"renew\"}", "{\"t\":\"cfg\",\"name\":null}",
    "{\"t\":\"prekeys\",\"k\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"AA\",1]}",
    "{\"t\":\"prekeys\",\"k\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"]}",
    "{\"t\":\"prekey\",\"for\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}",
    "{\"t\":\"mbox\",\"to\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"d\":\"AAAA\"}",
    "{\"t\":\"mbox\",\"to\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"d\":\"!!\"}",
    "{\"t\":\"approve\",\"id\":\"AAAA\",\"ok\":true}", "{\"t\":\"import_members\",\"blob\":\"R0hNMQE\"}",
    "{\"t\":\"migrate_sign\",\"ed\":\"AA\",\"x\":\"AA\",\"a\":\"x\"}", "{\"t\":\"export_members\"}", "{\"t\":\"seal\"}", "[]", "{", "\"t\"", "{\"t\":123}",
};

int main(int argc, char **argv)
{
    long iters = argc > 1 ? atol(argv[1]) : 200000;
    if (sodium_init() < 0) return 1;
    gh_platform_t p = { now_ms, rnd, sendf, closef, persist, admin, ev };
    gh_identity_t id; memset(&id, 0, sizeof(id));
    crypto_sign_keypair(id.ed_pk, id.ed_sk);
    gh_x25519_keypair(id.x_pk, id.x_sk);
    strcpy(id.name, "fuzz");
    gh_hub_init(&p, &id, NULL, 0);
    uint8_t inst[16]; gh_instance_id(id.ed_pk, inst);
    uint8_t prologue[26]; memcpy(prologue, "Pilotflame/1", 10); memcpy(prologue + 10, inst, 16);

    uint8_t buf[4096], pt[4096];
    uint8_t rvkey[32], rvsid[8], rvpacket[GH_RV_PACKET_LEN], recovered[GH_RV_MAX_FRAME], outsid[8];
    char rvtopic[GH_RV_TOPIC_LEN + 1];
    randombytes_buf(rvkey, sizeof(rvkey));
    randombytes_buf(rvsid, sizeof(rvsid));
    gh_rv_device_topic(rvkey, 12345, rvtopic);
    for (long i = 0; i < iters; i++) {
        if (i % 32 == 0) {
            bool to_device = randombytes_uniform(2);
            size_t fl = randombytes_uniform((to_device ? GH_RV_MAX_FRAME_IN : GH_RV_MAX_FRAME) + 1), got = 0;
            randombytes_buf(buf, fl);
            if (gh_rv_seal(rvkey, rvtopic, to_device, rvsid, buf, fl, rvpacket) != 0 ||
                gh_rv_open(rvkey, rvtopic, to_device, rvpacket, sizeof(rvpacket), outsid, recovered, sizeof(recovered), &got) != 0 ||
                got != fl || memcmp(recovered, buf, fl) || memcmp(outsid, rvsid, 8)) abort();
            rvpacket[randombytes_uniform(sizeof(rvpacket))] ^= 1;
            if (gh_rv_open(rvkey, rvtopic, to_device, rvpacket, sizeof(rvpacket), outsid, recovered, sizeof(recovered), &got) == 0) abort();
            gh_rv_open(rvkey, rvtopic, to_device, rvpacket, randombytes_uniform(sizeof(rvpacket)), outsid, recovered, sizeof(recovered), &got);
        }
        t_ms += randombytes_uniform(500);
        uint32_t conn = randombytes_uniform(40);
        int mode = randombytes_uniform(4);
        if (mode == 0) {
            size_t l = randombytes_uniform(2100);
            randombytes_buf(buf, l);
            if (l && randombytes_uniform(2)) buf[0] = randombytes_uniform(4);
            gh_hub_on_frame(randombytes_uniform(2), conn, buf, l);
        } else {
            /* valid handshake */
            uint8_t csk[32], cpk[32]; gh_x25519_keypair(cpk, csk);
            gh_hs_t hs; gh_cipher_t tx, rx;
            gh_hs_init(&hs, true, prologue, sizeof(prologue), csk, id.x_pk);
            size_t ol = 0; buf[0] = 1; buf[1] = 1;
            gh_hs_write_msg1(&hs, (const uint8_t *)"{}", 2, buf + 2, sizeof(buf) - 2, &ol);
            last_len = 0;
            gh_hub_on_frame(0, 1000 + conn, buf, ol + 2);
            if (last_len < 2 || last[0] != 2) continue;
            size_t pl = 0;
            if (gh_hs_read_msg2(&hs, last + 1, last_len - 1, pt, sizeof(pt), &pl) != 0) { fprintf(stderr, "hs2 fail\n"); abort(); }
            gh_hs_split(&hs, &tx, &rx, NULL);
            for (int k = 0; k < 8; k++) {
                const char *sd = seeds[randombytes_uniform(sizeof(seeds) / sizeof(seeds[0]))];
                size_t l = strlen(sd);
                memcpy(pt, sd, l);
                int muts = randombytes_uniform(4);
                for (int m = 0; m < muts && l; m++) pt[randombytes_uniform(l)] = randombytes_uniform(256);
                if (randombytes_uniform(8) == 0) { l = randombytes_uniform(1900); randombytes_buf(pt, l); }
                buf[0] = 3;
                gh_cipher_encrypt(&tx, NULL, 0, pt, l, buf + 1);
                gh_hub_on_frame(0, 1000 + conn, buf, l + 17);
            }
            if (randombytes_uniform(2)) gh_hub_on_close(0, 1000 + conn);
        }
        if (i % 97 == 0) gh_hub_tick();
    }
    /* unlock responder: random frames must never crash, never yield DONE */
    gh_unlock_cfg_t uc; memset(&uc, 0, sizeof(uc));
    randombytes_buf(uc.unlock_sk, 32); randombytes_buf(uc.owner_pk, 32); randombytes_buf(uc.boot, 16);
    gh_unlock_t *u = gh_unlock_new(&uc);
    for (long i = 0; i < iters / 4; i++) {
        size_t l = randombytes_uniform(1100), ol = 0;
        randombytes_buf(buf, l);
        if (l) buf[0] = 1 + 2 * randombytes_uniform(2);
        if (gh_unlock_handle(u, (uint64_t)i * 100000, buf, l, pt, sizeof(pt), &ol) == GH_UNLOCK_DONE) abort();
    }
    gh_unlock_free(u);
    gh_hub_shutdown();
    printf("fuzz_hub: %ld iterations OK\n", iters);
    return 0;
}
