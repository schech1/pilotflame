# libsecp256k1 v0.6.0 (bitcoin-core, MIT) – only for Nostr event signatures (BIP-340).
# Smallest precomputed tables to fit the ESP32 (2 KB gen table, window 2).
idf_component_register(SRCS "upstream/src/secp256k1.c"
                            "upstream/src/precomputed_ecmult.c"
                            "upstream/src/precomputed_ecmult_gen.c"
                       INCLUDE_DIRS "upstream/include"
                       PRIV_INCLUDE_DIRS "upstream/src" "upstream")
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    ENABLE_MODULE_SCHNORRSIG=1 ENABLE_MODULE_EXTRAKEYS=1
    ECMULT_WINDOW_SIZE=2 COMB_BLOCKS=2 COMB_TEETH=5)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function -Wno-error)
