# SPDX-FileCopyrightText: © 2024 Tiny Tapeout
# SPDX-License-Identifier: Apache-2.0

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles


async def write_reg(dut, addr: int, data: int):
    """Write a byte to Akiva's wrapper_encrypt via 2-FF synchronized TO_WRITE strobe."""
    dut.ui_in.value = data & 0xFF
    dut.uio_in.value = addr & 0x3F
    await ClockCycles(dut.clk, 1)
    dut.uio_in.value = (1 << 6) | (addr & 0x3F)  # TO_WRITE = 1
    await ClockCycles(dut.clk, 4)
    dut.uio_in.value = addr & 0x3F               # TO_WRITE = 0
    await ClockCycles(dut.clk, 3)


async def read_reg(dut, addr: int) -> int:
    """Read a byte from Akiva's wrapper_encrypt via 2-FF synchronized TO_READ strobe."""
    dut.uio_in.value = addr & 0x3F
    await ClockCycles(dut.clk, 1)
    dut.uio_in.value = (1 << 7) | (addr & 0x3F)  # TO_READ = 1
    await ClockCycles(dut.clk, 4)
    val = int(dut.uo_out.value)
    dut.uio_in.value = addr & 0x3F               # TO_READ = 0
    await ClockCycles(dut.clk, 3)
    return val


async def wait_ready(dut, max_polls: int = 100) -> int:
    """Poll status register (addr 49) until bit 0 (ready) is set."""
    for _ in range(max_polls):
        st = await read_reg(dut, 49)
        if st & 0x01:
            return st
        await ClockCycles(dut.clk, 2)
    raise TimeoutError("Timed out waiting for wrapper ready flag")


@cocotb.test()
async def test_ascon_aead128_nist_golden(dut):
    """Verify Akiva's VHDL ASCON-AEAD128 encryptor against official NIST SP 800-232 golden vector."""
    dut._log.info("Starting ASCON-AEAD128 (VHDL) Tiny Tapeout test")

    # 50 MHz clock (20 ns period, matching tt-ascon-sky)
    clock = Clock(dut.clk, 20, unit="ns")
    cocotb.start_soon(clock.start())

    # Reset (active-low rst_n -> active-high RESET inside tt_um_ascon_akiva)
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 10)
    dut.rst_n.value = 1
    await ClockCycles(dut.clk, 5)

    # NIST SP 800-232 Golden Vector (8B AD, 5B PT)
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    nonce = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    ad = bytes.fromhex("a0a1a2a3a4a5a6a7")
    pt = bytes.fromhex("b0b1b2b3b4")
    expected_ct = bytes.fromhex("5677c65432")
    expected_tag = bytes.fromhex("3b789933da4f8d922fa7fa9ad33dbbf5")

    # 1. Write Key (addr 0..15) and Nonce (addr 16..31)
    for i, b in enumerate(key):
        await write_reg(dut, i, b)
    for i, b in enumerate(nonce):
        await write_reg(dut, 16 + i, b)

    # 2. Configure init_has_ad = 1 (addr 52) and send START_INIT (addr 48 = 0x01)
    await write_reg(dut, 52, 1)
    await write_reg(dut, 48, 0x01)
    st = await wait_ready(dut)
    assert (st & 0x08) == 0, f"Error flag set after init! status=0x{st:02x}"

    # 3. Write 8B AD (addr 32..39), block_bytes=8 (addr 50), is_ad=1 & is_last=1 (addr 51 = 0x03)
    for i, b in enumerate(ad):
        await write_reg(dut, 32 + i, b)
    await write_reg(dut, 50, len(ad))
    await write_reg(dut, 51, 0x03)
    await write_reg(dut, 48, 0x02)
    st = await wait_ready(dut)
    assert (st & 0x08) == 0, f"Error flag set after AD! status=0x{st:02x}"

    # 4. Write 5B PT (addr 32..36), block_bytes=5 (addr 50), is_ad=0 & is_last=1 (addr 51 = 0x02)
    for i, b in enumerate(pt):
        await write_reg(dut, 32 + i, b)
    await write_reg(dut, 50, len(pt))
    await write_reg(dut, 51, 0x02)
    await write_reg(dut, 48, 0x02)
    st = await wait_ready(dut)
    assert (st & 0x08) == 0, f"Error flag set after PT! status=0x{st:02x}"
    assert (st & 0x02) != 0, f"Expected result_valid=1, status=0x{st:02x}"
    assert (st & 0x04) != 0, f"Expected transaction_done=1, status=0x{st:02x}"

    # 5. Read back Ciphertext (addr 0..4) and Tag (addr 16..31)
    actual_ct = bytes([await read_reg(dut, i) for i in range(len(pt))])
    actual_tag = bytes([await read_reg(dut, 16 + i) for i in range(16)])

    dut._log.info(f"CT : got={actual_ct.hex()} exp={expected_ct.hex()}")
    dut._log.info(f"TAG: got={actual_tag.hex()} exp={expected_tag.hex()}")

    assert actual_ct == expected_ct, f"CT mismatch: got {actual_ct.hex()}, expected {expected_ct.hex()}"
    assert actual_tag == expected_tag, f"Tag mismatch: got {actual_tag.hex()}, expected {expected_tag.hex()}"
