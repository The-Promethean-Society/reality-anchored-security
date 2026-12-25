#ifndef PROMETHEAN_FFI_H
#define PROMETHEAN_FFI_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t chain_height;
    uint32_t state_elements;
    uint16_t parity_equilibrium_bp;
    uint16_t effective_presence_bp;
    uint16_t locale_winners;
    uint16_t sybils_clamped;
    uint32_t mmr_bytes;
    uint64_t daily_prom_issuance;
    uint64_t uvt_envelope;
    uint8_t  watch_coupled;
    uint8_t  glasses_coupled;
    uint8_t  unit_root_prefix[8];
} PrometheanStatePacket;

int32_t prom_validate_wire_frame(const uint8_t *ptr, size_t len);
int32_t prom_verify_mmr_bytes(const uint8_t *ptr, size_t len);
uint64_t prom_simulate_pulse_tick(uint8_t seed, uint16_t presence_bp, uint32_t sybil_neighbors);
uint64_t prom_simulate_companion_tick(uint8_t seed, uint16_t base_bp, uint32_t sybils, uint8_t watch_on, uint8_t glasses_on);
PrometheanStatePacket prom_hydrate_state(uint8_t seed, uint16_t base_bp, uint32_t sybils, uint8_t watch_on, uint8_t glasses_on);
#endif
