library IEEE;
use IEEE.STD_LOGIC_1164.ALL;

-- Tiny Tapeout top-level wrapper for Akiva Cohen's ASCON-AEAD128 Basic Encryptor
-- Pin mapping:
--   ui_in[7:0]  -> DATA_IN[7:0]
--   uo_out[7:0] -> DATA_OUT[7:0]
--   uio_in[5:0] -> ADDRESS[5:0]
--   uio_in[6]   -> TO_WRITE
--   uio_in[7]   -> TO_READ
--   clk         -> CLK
--   not rst_n   -> RESET (active-high)

entity tt_um_ascon_akiva is
    port (
        ui_in   : in  std_logic_vector(7 downto 0);
        uo_out  : out std_logic_vector(7 downto 0);
        uio_in  : in  std_logic_vector(7 downto 0);
        uio_out : out std_logic_vector(7 downto 0);
        uio_oe  : out std_logic_vector(7 downto 0);
        ena     : in  std_logic;
        clk     : in  std_logic;
        rst_n   : in  std_logic
    );
end tt_um_ascon_akiva;

architecture Behavioral of tt_um_ascon_akiva is
    signal reset_high : std_logic;
begin
    reset_high <= not rst_n;

    -- All bidirectional pins are used as inputs
    uio_out <= (others => '0');
    uio_oe  <= (others => '0');

    u_wrapper : entity work.wrapper
        port map (
            CLK      => clk,
            RESET    => reset_high,
            TO_READ  => uio_in(7),
            TO_WRITE => uio_in(6),
            ADDRESS  => uio_in(5 downto 0),
            DATA_IN  => ui_in,
            DATA_OUT => uo_out
        );

end Behavioral;
