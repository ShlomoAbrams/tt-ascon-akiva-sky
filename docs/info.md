## How it works

This project wraps Akiva Cohen's modular VHDL **ASCON-AEAD128** (NIST SP 800-232) Basic encryption core (`ascon_pack.vhd`, `ASCON_ROUND.vhd`, `ASCON_PERMUTATION.vhd`, `ASCON_TOP_LEVEL.vhd`, `wrapper_encrypt.vhd`) into a Tiny Tapeout Sky130 top-level (`tt_um_ascon_akiva`) for direct ASIC area, utilization, and timing comparison against `tt_um_ascon`.

### Pin Mapping
- `ui_in[7:0]` → `DATA_IN[7:0]` (8-bit write data bus)
- `uo_out[7:0]` → `DATA_OUT[7:0]` (8-bit read data bus)
- `uio_in[5:0]` → `ADDRESS[5:0]` (6-bit register address)
- `uio_in[6]` → `TO_WRITE` (2-FF synchronized write strobe)
- `uio_in[7]` → `TO_READ` (2-FF synchronized read strobe)
- `rst_n` → inverted internally to active-high `RESET`

## How to test

1. Assert `rst_n = 0` for several clock cycles, then release `rst_n = 1`.
2. Write the 16-byte Key to addresses `0..15` and 16-byte Nonce to addresses `16..31` using `TO_WRITE` (`uio_in[6]`).
3. Write `1` (or `0` for empty AD) to address `52`, then write `0x01` to address `48` to initialize.
4. Poll status at address `49` using `TO_READ` (`uio_in[7]`) until bit 0 (`ready`) is high.
5. Write AD/PT blocks to addresses `32..47`, byte length to address `50`, block flags (`bit 0 = is_ad`, `bit 1 = is_last`) to address `51`, and `0x02` to address `48`.
6. Read Ciphertext from addresses `0..15` and Authentication Tag from addresses `16..31`.

## External hardware

None required (standard 8-bit parallel GPIO host interface, compatible with Raspberry Pi or microcontroller).
