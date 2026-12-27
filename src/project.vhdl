library IEEE;
	use IEEE.std_logic_1164.all;
	use IEEE.numeric_std.all;

package ascon_pack is                                                             -- Statement

    subtype slv128_t is std_logic_vector(127 downto 0);                           -- Convenient 128-bit type for key, nonce, rate blocks and tag.

    function ext128_to_internal(d : slv128_t) return slv128_t;                    -- Convert KAT byte order to Ascon little-endian integer order.

    function internal128_to_ext(d : slv128_t) return slv128_t;                    -- Convert internal little-endian order back to KAT/output byte order.

    function make_internal_block(                                                 -- Build a rate block and optionally add NIST Ascon padding.	                                                                               
        d           : slv128_t;
        n           : unsigned(4 downto 0);
        add_padding : boolean
    ) return slv128_t;

    function internal_to_ext_valid(                                                -- Return only the valid ciphertext bytes in external order.
        d : slv128_t;
        n : unsigned(4 downto 0)
    ) return slv128_t;

end package ascon_pack;

package body ascon_pack is                                                       -- Implementation

-- =========================================================================
    -- FUNCTION: ext128_to_internal
    -- PURPOSE : Converts a 128-bit word from external byte order (Big-Endian)
    --           to Ascon's internal integer byte order (Little-Endian).
    -- ======================================================================
    function ext128_to_internal(d : slv128_t) return slv128_t is
        variable r : slv128_t := (others => '0');                               -- Temporary variable to store the byte-swapped result
    begin
        for i in 0 to 15 loop                                                   -- Loop through all 16 bytes (128 bits total)
            r(8*i+7 downto 8*i) := d(127-8*i downto 120-8*i);                   -- Take byte 'i' from the top end of input (Big-Endian) 
        end loop;                                                               -- and place it into byte 'i' at the bottom end of result (Little-Endian)       
        return r;                                                               -- Return the converted 128-bit block
    end function;

-- =========================================================================
    -- FUNCTION: internal128_to_ext
    -- PURPOSE : Converts a 128-bit word from Ascon's internal integer byte order
    --           (Little-Endian) back to external byte order (Big-Endian).
    -- =========================================================================
    function internal128_to_ext(d : slv128_t) return slv128_t is                  -- Convert internal little-endian order back to KAT/output byte order.
        variable r : slv128_t := (others => '0');                                 -- Temporary result, cleared so unused bytes are zero.
    begin
        for i in 0 to 15 loop                                                     -- Process each byte independently.
            r(127-8*i downto 120-8*i) :=  d(8*i+7 downto 8*i);                    -- Move internal byte i back to normal external display order.              
        end loop;
        return r;                                                                 -- Return the converted/padded 128-bit block.
    end function;
	
-- =========================================================================
    -- FUNCTION: make_internal_block
    -- PURPOSE : Converts an input byte block to internal Little-Endian order
    --           and optionally appends NIST Ascon padding (0x01 bit/byte).
    -- =========================================================================
    function make_internal_block
	(                                                                             -- Build a rate block and optionally add NIST Ascon padding.
        d           : slv128_t;
        n           : unsigned(4 downto 0);
        add_padding : boolean
    )
	return slv128_t is
        variable r  : slv128_t := (others => '0');
        variable ni : integer;
    begin
        ni := to_integer(n);                                                      -- Convert DATA_BYTES to an integer in range 0..16.

        assert ni >= 0 and ni <= 16                                               -- Protect against an invalid block length.
            report "DATA_BYTES must be in range 0..16"
            severity failure;

        for i in 0 to 15 loop                                                     -- Process each byte independently.
            if i < ni then                                                        -- Copy only bytes that are really part of the message.
                r(8*i+7 downto 8*i) := d(127-8*i downto 120-8*i);                 -- Put external byte i at internal byte position i (LSB-first integer form).
            elsif add_padding and i = ni then                                     -- Partial/empty last block needs the NIST pad bit.
                r(8*i+7 downto 8*i) := x"01";                                     -- Append 0x01 in little-endian integer form (Appendix A.2).
            end if;
        end loop;

        return r;                                                                 -- Return the converted/padded 128-bit block.
    end function;

-- =========================================================================
    -- FUNCTION: internal_to_ext_valid
    -- PURPOSE : Extracts only the valid payload bytes from internal order
    --           and converts them back to external byte order (Big-Endian).
    -- =========================================================================
    function internal_to_ext_valid
	(                                                                           -- Return only the valid ciphertext bytes in external order.
        d : slv128_t;
        n : unsigned(4 downto 0)
    )
	return slv128_t is
        variable r  : slv128_t := (others => '0');
        variable ni : integer;
    begin
        ni := to_integer(n);                                                      -- Convert DATA_BYTES to an integer in range 0..16.

        for i in 0 to 15 loop                                                     -- Process each byte independently.
            if i < ni then                                                        -- Copy only bytes that are really part of the message.
                r(127-8*i downto 120-8*i) := d(8*i+7 downto 8*i);                 -- Move internal byte i back to normal external display order.                 
            end if;
        end loop;
		
        return r;                                                                 -- Return the converted/padded 128-bit block.
    end function;

end package body ascon_pack;


library IEEE;
	use IEEE.std_logic_1164.all;                                                        
    
entity ASCON_ROUND is
    port 
	(
        ROUND_CONST : in std_logic_vector(7 downto 0);                              -- 8-bit round constant input to differentiate rounds
        S0_in, S1_in, S2_in, S3_in, S4_in : in std_logic_vector(63 downto 0);       -- 64-bit input state words (Total 320 bits)
        S0_out, S1_out, S2_out, S3_out, S4_out : out std_logic_vector(63 downto 0)  -- 64-bit output state words after 1 round
    );
end ASCON_ROUND;

architecture Behavioral of ASCON_ROUND is
    signal S0_pc, S1_pc, S2_pc, S3_pc, S4_pc : std_logic_vector(63 downto 0);       -- State after constant-addition layer pC.
    signal S0_ps, S1_ps, S2_ps, S3_ps, S4_ps : std_logic_vector(63 downto 0);       -- State after substitution layer pS.
	
begin
    ----------------------------------------------------------------------------
    -- 1. CONSTANT ADDITION pC
    ----------------------------------------------------------------------------
    S0_pc <= S0_in;                                                               -- pC does not change S0.
    S1_pc <= S1_in;                                                               -- pC does not change S1.
    S2_pc <= S2_in(63 downto 8) & (S2_in(7 downto 0) xor ROUND_CONST);            --   S2[7:0] <- S2[7:0] XOR round_constant The remaining bits are unchanged.
    S3_pc <= S3_in;                                                               -- pC does not change S3.
    S4_pc <= S4_in;                                                               -- pC does not change S4.
	
    ----------------------------------------------------------------------------
    -- 2. SUBSTITUTION LAYER pS
    ----------------------------------------------------------------------------
    process(S0_pc, S1_pc, S2_pc, S3_pc, S4_pc)                                    -- Combinational bit-sliced S-box, applied to 64 slices in parallel.
        variable x0, x1, x2, x3, x4 : std_logic_vector(63 downto 0);              -- Working vectors for the five S-box bit planes.
        variable t0, t1, t2, t3, t4 : std_logic_vector(63 downto 0);              -- Temporary vectors for the non-linear S-box terms.
    begin

        x0 := S0_pc xor S4_pc;                                                    -- S-box input affine step.
        x1 := S1_pc;                                                              -- S1 enters this step unchanged.
        x2 := S2_pc xor S1_pc;                                                    -- S-box input affine step.
        x3 := S3_pc;                                                              -- S3 enters this step unchanged.
        x4 := S4_pc xor S3_pc;                                                    -- S-box input affine step.

        t0 := x0 xor ((not x1) and x2);                                           -- Non-linear chi term for output plane 0.
        t1 := x1 xor ((not x2) and x3);                                           -- Non-linear chi term for output plane 1.
        t2 := x2 xor ((not x3) and x4);                                           -- Non-linear chi term for output plane 2.
        t3 := x3 xor ((not x4) and x0);                                           -- Non-linear chi term for output plane 3.
        t4 := x4 xor ((not x0) and x1);                                           -- Non-linear chi term for output plane 4.

        t1 := t1 xor t0;                                                          -- Final S-box affine mixing.
        t0 := t0 xor t4;                                                          -- Final S-box affine mixing.
        t3 := t3 xor t2;                                                          -- Final S-box affine mixing.
        t2 := not t2;                                                             -- Final S-box inversion required by Ascon.

        S0_ps <= t0;                                                              -- Store S-box output S0.
        S1_ps <= t1;                                                              -- Store S-box output S1.
        S2_ps <= t2;                                                              -- Store S-box output S2.
        S3_ps <= t3;                                                              -- Store S-box output S3.
        S4_ps <= t4;                                                              -- Store S-box output S4.
    end process;

    ----------------------------------------------------------------------------
    -- 3. LINEAR DIFFUSION LAYER pL
    ----------------------------------------------------------------------------
    S0_out <= S0_ps xor (S0_ps(18 downto 0) & S0_ps(63 downto 19)) xor (S0_ps(27 downto 0) & S0_ps(63 downto 28));    -- S0 = S0 XOR ROTR(S0,19) XOR ROTR(S0,28)
    S1_out <= S1_ps xor (S1_ps(60 downto 0) & S1_ps(63 downto 61)) xor (S1_ps(38 downto 0) & S1_ps(63 downto 39));    -- S1 = S1 XOR ROTR(S1,61) XOR ROTR(S1,39)
    S2_out <= S2_ps xor (S2_ps(0) & S2_ps(63 downto 1)) xor (S2_ps(5 downto 0) & S2_ps(63 downto 6));                 -- S2 = S2 XOR ROTR(S2, 1) XOR ROTR(S2, 6)
    S3_out <= S3_ps xor (S3_ps(9 downto 0) & S3_ps(63 downto 10)) xor (S3_ps(16 downto 0) & S3_ps(63 downto 17));     -- S3 = S3 XOR ROTR(S3,10) XOR ROTR(S3,17)
    S4_out <= S4_ps xor (S4_ps(6 downto 0) & S4_ps(63 downto 7)) xor (S4_ps(40 downto 0) & S4_ps(63 downto 41));      -- S4 = S4 XOR ROTR(S4, 7) XOR ROTR(S4,41)
end architecture Behavioral;



library IEEE;
	use IEEE.std_logic_1164.all;
	use IEEE.numeric_std.all;

entity ASCON_PERMUTATION is
    port 
	(
        CLK       : in  std_logic;                                                -- System clock.
        RESET     : in  std_logic;                                                -- Active-high reset.
        START     : in  std_logic;                                                -- One-cycle request to start a permutation.
        ROUND_SEL : in  std_logic;                                                -- Select p[8] or p[12]: 0=8 rounds, 1=12 rounds.
        STATE_IN  : in  std_logic_vector(319 downto 0);                           -- 320-bit Ascon state input.
        STATE_OUT : out std_logic_vector(319 downto 0);                           -- 320-bit state after the selected permutation.
        DONE      : out std_logic                                                 -- Pulses high when the permutation result is ready.
    );
end ASCON_PERMUTATION;

architecture MY_ASCON_PERMUTATION of ASCON_PERMUTATION is
    component ASCON_ROUND                                                         -- Reuse one combinational round block over several clock cycles.
        port 
		(
            ROUND_CONST : in std_logic_vector(7 downto 0);
            S0_in, S1_in, S2_in, S3_in, S4_in : in std_logic_vector(63 downto 0);
            S0_out, S1_out, S2_out, S3_out, S4_out : out std_logic_vector(63 downto 0)
        );
    end component;

    type StateType is (IDLE, PROCESS_ROUND, FINISH);                              -- Small control FSM: load, iterate rounds, finish.
    signal state : StateType := IDLE;
    signal current_state : std_logic_vector(319 downto 0) := (others => '0');     -- Registered 320-bit state between rounds.
    signal round_out : std_logic_vector(319 downto 0);                            -- Combinational output of the current ASCON_ROUND.
    signal round_counter : integer range 0 to 11 := 0;                            -- NIST round index; final implemented round is 11.
    signal current_round_const : std_logic_vector(7 downto 0);                    -- 8-bit constant selected from NIST Table 5.
	
begin
    ROUND_INST : ASCON_ROUND
        port map 
		(
            ROUND_CONST => current_round_const,                                   -- Feed the constant for the current round.
            S0_in => current_state(63 downto 0),                                  -- Internal mapping: low 64 bits hold S0.
            S1_in => current_state(127 downto 64),                                -- Next 64 bits hold S1.
            S2_in => current_state(191 downto 128),                               -- Next 64 bits hold S2.
            S3_in => current_state(255 downto 192),                               -- Next 64 bits hold S3.
            S4_in => current_state(319 downto 256),                               -- High 64 bits hold S4.
            S0_out => round_out(63 downto 0),
            S1_out => round_out(127 downto 64),
            S2_out => round_out(191 downto 128),
            S3_out => round_out(255 downto 192),
            S4_out => round_out(319 downto 256)
        );

    process(round_counter)                                         -- ROUND CONSTANT LOOKUP
    begin
        case round_counter is
            when 0 => current_round_const <= x"F0";
            when 1 => current_round_const <= x"E1";
            when 2 => current_round_const <= x"D2";
            when 3 => current_round_const <= x"C3";
            when 4 => current_round_const <= x"B4";
            when 5 => current_round_const <= x"A5";
            when 6 => current_round_const <= x"96";
            when 7 => current_round_const <= x"87";
            when 8 => current_round_const <= x"78";
            when 9 => current_round_const <= x"69";
            when 10 => current_round_const <= x"5A";
            when 11 => current_round_const <= x"4B";
            when others => current_round_const <= x"00";
        end case;
    end process;

    process(CLK, RESET)
    begin
        if RESET = '1' then                                                       -- Return the engine to a known idle state.
            state         <= IDLE;
            current_state <= (others => '0');
            round_counter  <= 0;
            STATE_OUT      <= (others => '0');
            DONE           <= '0';
			
        elsif rising_edge(CLK) then
            case state is
                when IDLE =>                                                      -- Wait for a new permutation request.
                    DONE <= '0';
                    if START = '1' then
                        current_state <= STATE_IN;                                -- Load the 320-bit input state before round processing.
                        if ROUND_SEL = '1' then                                   -- p[12] uses NIST rounds 0..11.
                            round_counter <= 0;                                   -- Start p[12] at constant F0.
                        else
                            round_counter <= 4;                                   -- Start p[8] at constant B4 (rounds 4..11).
                        end if;
                        state <= PROCESS_ROUND;                                   -- Move to iterative round processing.
                    end if;

                when PROCESS_ROUND =>                                             -- One ASCON_ROUND result is registered each clock.
                    current_state <= round_out;                                   -- Save pL output as input state for the next round.
                    if round_counter = 11 then                                    -- Round 11 is the last required round.
                        state <= FINISH;
                    else
                        round_counter <= round_counter + 1;                       -- Select the next NIST round constant.
                    end if;

                when FINISH =>                                                    -- Publish final state and pulse DONE.
                    STATE_OUT <= current_state;                                   -- Return the state after all selected rounds.
                    DONE <= '1';                                                  -- Tell TOP LEVEL that the permutation is complete.
                    state <= IDLE;

                when others =>
                    state <= IDLE;
                    DONE <= '0';
            end case;
        end if;
    end process;
end architecture MY_ASCON_PERMUTATION;




library IEEE;
	use IEEE.std_logic_1164.all;
	use IEEE.numeric_std.all;
	use work.ascon_pack.all;

entity ASCON_TOP_LEVEL is
    port 
	(
        CLK        : in  std_logic;                                               -- System clock.
        RESET      : in  std_logic;                                               -- Active-high reset for TOP and permutation engine.
        START      : in  std_logic;                                               -- Accept a new transaction or data block when READY=1.

        KEY        : in  std_logic_vector(127 downto 0);                          -- 128-bit secret key K.
        NONCE      : in  std_logic_vector(127 downto 0);                          -- 128-bit nonce N; must be unique per key in normal use.

        DATA_IN    : in  std_logic_vector(127 downto 0);                          -- Up to one 128-bit AD/PT block in external byte order.
        DATA_BYTES : in  unsigned(4 downto 0);                                    -- Number of valid input bytes, 0..16.
        PROCESS_AD : in  std_logic;                                               -- At transaction start, tells the FSM whether AD is non-empty.
        IS_LAST    : in  std_logic;                                               -- Marks the last real AD/PT block supplied by the caller.

        DATA_OUT   : out std_logic_vector(127 downto 0);                          -- Ciphertext block; valid bytes equal DATA_BYTES.
        TAG        : out std_logic_vector(127 downto 0);                          -- 128-bit authentication tag T.
        READY      : out std_logic;                                               -- High means START may be accepted.
        DONE       : out std_logic                                                -- One-cycle completion indication; TAG is ready.
    );
end ASCON_TOP_LEVEL;

architecture Behavioral of ASCON_TOP_LEVEL is

    component ASCON_PERMUTATION is                                                 -- Ascon permutation component
        port 
		(
            CLK       : in  std_logic;
            RESET     : in  std_logic;
            START     : in  std_logic;
            ROUND_SEL : in  std_logic;
            STATE_IN  : in  std_logic_vector(319 downto 0);
            STATE_OUT : out std_logic_vector(319 downto 0);
            DONE      : out std_logic
        );
    end component;

    type TopStateType is 
	(                                                                               
        IDLE,                                                                     -- Wait for START pulse, convert input byte order, and build initial 320-bit state
        START_INIT_PERM,                                                          -- Start 12-round initial permutation (p[12])
        WAIT_INIT_PERM,                                                           -- Wait for p[12] to finish, then XOR Key into state (S3||S4)

        WAIT_AD_INPUT,                                                            -- Accept AD block, pad if needed, and XOR into state rate (S0||S1)
        WAIT_AD_PERM,                                                             -- Wait for 8-round permutation (p[8]) after an AD block
        START_AD_EMPTY_PAD_PERM,                                                  -- Absorb empty pad block for 16-byte aligned AD
        WAIT_AD_EMPTY_PAD_PERM,                                                   -- Wait for p[8] on the extra AD pad block

        DOMAIN_SEPARATION,                                                        -- Flip 1-bit in state MSB to separate AD from Plaintext phase

        WAIT_PT_INPUT,                                                            -- Accept Plaintext, encrypt to Ciphertext output, and absorb into state
        WAIT_PT_PERM,                                                             -- Wait for 8-round permutation (p[8]) after a full Plaintext block
        APPLY_PT_EMPTY_PAD,                                                       -- Absorb empty pad block for 16-byte aligned Plaintext

        START_FINAL_PERM,                                                         -- XOR Key into state (S2||S3) and start 12-round final permutation (p[12])
        WAIT_FINAL_PERM,                                                          -- Wait for p[12] to finish, compute Tag (T = S3||S4 XOR K), and raise DONE

        FINISH                                                                    -- Clear DONE signal and return to IDLE for next transaction
    );

    signal current_top_state : TopStateType := IDLE;
    signal state_reg : std_logic_vector(319 downto 0) := (others => '0');         -- 320-bit Ascon state; S0 is low 64 bits and S4 is high 64 bits.

    signal key_internal_reg : std_logic_vector(127 downto 0) := (others => '0');  -- Key stored in internal little-endian byte order.
    signal has_ad_reg       : std_logic := '0';                                   -- Remembers whether this transaction has non-empty AD.
    signal block_last_reg   : std_logic := '0';                                   -- Remembers IS_LAST while p[8] is running.

    signal perm_start     : std_logic := '0';                                     -- One-cycle START pulse sent to ASCON_PERMUTATION.
    signal perm_round_sel : std_logic := '0';                                     -- 0=p[8], 1=p[12].
    signal perm_state_in  : std_logic_vector(319 downto 0) := (others => '0');  
    signal perm_state_out : std_logic_vector(319 downto 0);
    signal perm_done      : std_logic;

    constant ASCON_AEAD_IV : std_logic_vector(63 downto 0):= x"00001000808C0001";          -- IV = 0x00001000808c0001.
    constant ZERO128 : std_logic_vector(127 downto 0):= (others => '0');                   -- Reusable all-zero block for empty padding blocks.
        
begin
    PERM_INST : ASCON_PERMUTATION
        port map 
		(
            CLK       => CLK,
            RESET     => RESET,
            START     => perm_start,
            ROUND_SEL => perm_round_sel,
            STATE_IN  => perm_state_in,
            STATE_OUT => perm_state_out,
            DONE      => perm_done
        );

    process(CLK, RESET)
        variable temp_state    : std_logic_vector(319 downto 0);
        variable key_int       : std_logic_vector(127 downto 0);
        variable nonce_int     : std_logic_vector(127 downto 0);
        variable block_int     : std_logic_vector(127 downto 0);
        variable padded_int    : std_logic_vector(127 downto 0);
        variable cipher_int    : std_logic_vector(127 downto 0);
        variable n             : integer;
    begin

        if RESET = '1' then                                                       -- Reset all FSM, state and handshake registers.
            current_top_state <= IDLE;
            state_reg         <= (others => '0');
            key_internal_reg  <= (others => '0');
            has_ad_reg        <= '0';
            block_last_reg    <= '0';

            perm_start        <= '0';
            perm_round_sel    <= '0';
            perm_state_in     <= (others => '0');

            DATA_OUT          <= (others => '0');
            TAG               <= (others => '0');
            READY             <= '1';
            DONE              <= '0';

        elsif rising_edge(CLK) then
		
            perm_start <= '0';                                                    -- Default: permutation START is a one-clock pulse.
            DONE       <= '0';                                                    -- Default: DONE is also a one-clock pulse.

            case current_top_state is
			
            -- =============================================================
            -- INITIALIZATION PHASE
            -- =============================================================
                when IDLE =>                                                      -- Wait for a new AEAD encryption transaction.
                    READY <= '1';

                    if START = '1' then                                           -- Accept input only on a START pulse.
                        READY    <= '0';
                        DATA_OUT <= (others => '0');                              -- Return only the real ciphertext bytes in external order.
                        TAG      <= (others => '0');

                        key_int   := ext128_to_internal(KEY);                     -- Convert external key bytes to NIST little-endian internal order.
                        nonce_int := ext128_to_internal(NONCE);                   -- Convert nonce bytes to the same internal order.

                        key_internal_reg <= key_int;                              -- Save the converted 128-bit key in an internal register for later use in initialization and finalization
                        has_ad_reg       <= PROCESS_AD;                           -- Save whether AD blocks are required to be processed.

                        state_reg(63 downto 0)    <= ASCON_AEAD_IV;               -- Initialization: S0 = IV.
                        state_reg(191 downto 64)  <= key_int;                     -- Initialization: S1||S2 = K.
                        state_reg(319 downto 192) <= nonce_int;                   -- Initialization: S3||S4 = N.

                        current_top_state <= START_INIT_PERM;
                    end if;

                when START_INIT_PERM =>                                           -- NIST initialization step: apply Ascon-p[12].
                    READY          <= '0';
                    perm_state_in  <= state_reg;
                    perm_round_sel <= '1';                                        -- Select p[12] for initialization/finalization.
                    perm_start     <= '1';
                    current_top_state <= WAIT_INIT_PERM;

                when WAIT_INIT_PERM =>                                            -- Wait until the 12-round permutation finishes.
                    READY <= '0';

                    if perm_done = '1' then
                        temp_state := perm_state_out;
                        temp_state(319 downto 192) := perm_state_out(319 downto 192)  xor key_internal_reg;      -- XOR K into S3||S4.     
                        state_reg <= temp_state;                                                                 -- Save the absorbed padded final plaintext state.

                        if has_ad_reg = '1' then                                                                 -- Process AD only when AD is non-empty.
                            READY <= '1';
                            current_top_state <= WAIT_AD_INPUT;
                        else
                            current_top_state <= DOMAIN_SEPARATION;
                        end if;
                    end if;
					
            -- =============================================================
            -- ASSOCIATED DATA (AD) PHASE
            -- =============================================================
                when WAIT_AD_INPUT =>                                             -- Accept the next associated-data block.
                    READY <= '1';                                                 -- Signal to external interface that module is ready for AD block

                    if START = '1' then                                           -- Execute only when external START pulse is received
                        READY <= '0';                                             -- Clear READY signal while processing input
                        n := to_integer(DATA_BYTES);                              -- Convert valid input byte count to integer 'n'

                        assert n >= 0 and n <= 16                                 -- Verify valid byte range (0 to 16 bytes)
                            report "Invalid AD DATA_BYTES"
                            severity failure;

                        assert (n = 16) or (IS_LAST = '1')                                    -- Verify that only the final AD block can be under 16 bytes
                            report "A non-final AD block must contain exactly 16 bytes"
                            severity failure;

                        if n = 16 then                                                         -- Full 16-byte block: convert to Little-Endian without padding
                            block_int := make_internal_block(DATA_IN, DATA_BYTES, false);
                        else                                                                   -- Partial block: convert to Little-Endian and add 0x01 pad
                            block_int := make_internal_block(DATA_IN, DATA_BYTES, true);
                        end if;

                        temp_state := state_reg;
                        temp_state(127 downto 0):= state_reg(127 downto 0) xor block_int;       -- Absorb AD block into state Rate (S0||S1) via XOR
                            
                        block_last_reg <= IS_LAST;                                -- Store IS_LAST flag to remember if this was final AD block
                        perm_state_in  <= temp_state;                             -- Pass updated state to permutation module
                        perm_round_sel <= '0';                                    -- Select 8-round mode (p[8]) for AD processing
                        perm_start     <= '1';                                    -- Trigger 1-cycle START pulse for permutation engine
                        current_top_state <= WAIT_AD_PERM;                        -- Move state machine to wait for p[8] completion
                    end if;

                when WAIT_AD_PERM =>                                              -- Wait for the p[8] required after each AD block.
                    READY <= '0';                                                 -- Keep READY low while the permutation engine is running

                    if perm_done = '1' then                                       -- Wait for permutation engine to complete its 8 rounds
                        state_reg <= perm_state_out;                              -- Save the new state generated by the permutation engine

                        if block_last_reg = '1' then                              -- Check if the processed AD block was marked as the last one

                            if DATA_BYTES = to_unsigned(16, 5) then               -- If last AD block was full (16 bytes), NIST requires an extra empty pad block
                                current_top_state <= START_AD_EMPTY_PAD_PERM;     -- Move to process the extra empty padding block
                            else
                                current_top_state <= DOMAIN_SEPARATION;           -- Partial AD block was already padded, move directly to Domain Separation
                            end if;
                        else
                            READY <= '1';                                         -- More AD blocks remain; raise READY signal
                            current_top_state <= WAIT_AD_INPUT;                   -- Return to wait for the next AD block
                        end if;
                    end if;
					
                when START_AD_EMPTY_PAD_PERM =>                                   -- Absorb pad(empty) because parse(A,128) creates an empty last block.
                    READY <= '0';                                                 -- Keep READY low while constructing and absorbing pad block

                    temp_state := state_reg;                                                    -- Copy current 320-bit state to temporary variable 
                    padded_int := make_internal_block(ZERO128, to_unsigned(0, 5), true);        -- Build empty padded block: input ZERO128 with 0 valid bytes and padding=true (results in 0x01 followed by zeros)
                    temp_state(127 downto 0) := state_reg(127 downto 0) xor padded_int;         -- Absorb empty padded block into state Rate (S0||S1) via XOR operation
                        

                    perm_state_in  <= temp_state;                             -- Pass updated state with absorbed pad to permutation engine
                    perm_round_sel <= '0';                                    -- Select 8-round mode (p[8]) for AD processing
                    perm_start     <= '1';                                    -- Trigger 1-cycle START pulse for permutation engine
                    current_top_state <= WAIT_AD_EMPTY_PAD_PERM;                  -- Move to wait state for permutation to complete


                when WAIT_AD_EMPTY_PAD_PERM =>                                    -- Wait for p[8] on the extra AD padding block.
                    READY <= '0';                                                 -- Keep READY low while waiting for permutation completion

                    if perm_done = '1' then                                       -- Check if 8-round permutation has completed
                        state_reg <= perm_state_out;                              -- Save permutation result into state register
                        current_top_state <= DOMAIN_SEPARATION;                   -- Transition to Domain Separation phase now that AD processing is complete
                    end if;
					
            -- =============================================================
            -- DOMAIN SEPARATION
            -- =============================================================
                when DOMAIN_SEPARATION =>                                         -- Separate AD processing from plaintext processing.
                    READY <= '0';                                                 -- Keep READY low during domain separation step

                    state_reg(319) <= state_reg(319) xor '1';                     -- Append domain bit: Appendix A.2 gives S4 ^= 0x8000000000000000.
                    READY <= '1';                                                 -- Signal readiness to receive Plaintext input
                    current_top_state <= WAIT_PT_INPUT;                           -- Transition to Plaintext input wait state
					
            -- =============================================================
            -- PLAINTEXT (PT) & ENCRYPTION PHASE
            -- =============================================================
                when WAIT_PT_INPUT =>                                             -- Accept the next plaintext block.
                    READY <= '1';                                                 -- Signal readiness to receive a new Plaintext block

                    if START = '1' then                                           -- Process input when START pulse arrives
                        READY <= '0';                                             -- Lower READY signal while processing
                        n := to_integer(DATA_BYTES);                              -- Convert input byte count to integer 'n'

                        assert n >= 0 and n <= 16                                 -- Check valid byte count range (0..16)
                            report "Invalid PT DATA_BYTES"
                            severity failure;

                        assert (n = 16) or (IS_LAST = '1')                        -- Only the final PT block can be shorter than 16 bytes
                            report "A non-final partial PT block is invalid"
                            severity failure;

                        block_int := make_internal_block(DATA_IN, DATA_BYTES, false);            -- Convert Plaintext block to Little-Endian (unpadded)
                        cipher_int := state_reg(127 downto 0) xor block_int;                     -- Encrypt: C = Rate XOR Plaintext
                        DATA_OUT <= internal_to_ext_valid(cipher_int, DATA_BYTES);               -- Send encrypted valid bytes to output DATA_OUT

                        if n < 16 then                                            -- Handle partial or empty final block (< 16 bytes)
                            assert IS_LAST = '1'                                  -- Verify that a partial block is marked as the last block
                                report "Partial PT block must be final"
                                severity failure;

                            padded_int := make_internal_block(DATA_IN, DATA_BYTES, true);        -- Convert and pad final block with 0x01

                            temp_state := state_reg;
                            temp_state(127 downto 0) := state_reg(127 downto 0) xor padded_int;  -- Absorb padded final block into Rate (S0||S1)

                            state_reg <= temp_state;                              -- Update internal state register
                            current_top_state <= START_FINAL_PERM;                -- Skip p[8] per NIST spec and go directly to Finalization
                        else                                                      -- Handle full 16-byte block
                            temp_state := state_reg;
                            temp_state(127 downto 0) := cipher_int;               -- Absorb Ciphertext into Rate (S0||S1)

                            block_last_reg <= IS_LAST;                            -- Store IS_LAST flag
                            perm_state_in  <= temp_state;                         -- Load state to permutation engine
                            perm_round_sel <= '0';                                -- Select 8-round mode (p[8])
                            perm_start     <= '1';                                -- Start permutation
                            current_top_state <= WAIT_PT_PERM;                    -- Transition to wait for p[8] completion
                        end if;
                    end if;

                when WAIT_PT_PERM =>                                              -- Wait for p[8] after a full plaintext/ciphertext block.
                    READY <= '0';                                                 -- Keep READY low while permutation engine is running

                    if perm_done = '1' then                                       -- Wait for 8-round permutation (p[8]) to complete
                        state_reg <= perm_state_out;                              -- Save permutation output into state register

                        if block_last_reg = '1' then                              -- Check if the processed block was the last Plaintext block
                            current_top_state <= APPLY_PT_EMPTY_PAD;              -- Exact 16-byte aligned PT needs an extra empty padded block
                        else
                            READY <= '1';                                         -- More Plaintext blocks remain; signal READY
                            current_top_state <= WAIT_PT_INPUT;                   -- Return to wait for next Plaintext block
                        end if;
                    end if;
					
                when APPLY_PT_EMPTY_PAD =>                                        -- Absorb pad(empty) after PT length exactly multiple of 16 bytes.
                    READY <= '0';                                                 -- Keep READY low while processing empty pad

                    temp_state := state_reg;                                                    -- Copy current state to temporary variable
                    padded_int := make_internal_block(ZERO128, to_unsigned(0, 5), true);        -- Build empty padded block (0x01 followed by zeros)
                    temp_state(127 downto 0) := state_reg(127 downto 0) xor padded_int;         -- Absorb empty padded block into state Rate (S0||S1) via XOR
                        
                    state_reg <= temp_state;                                                    -- Update state register with absorbed pad result
                    current_top_state <= START_FINAL_PERM;                                      -- Transition directly to Finalization phase without p[8]
					
            -- =============================================================
            -- FINALIZATION & TAG GENERATION PHASE
            -- =============================================================	
                when START_FINAL_PERM =>                                                              -- NIST finalization: key injection followed by p[12].
                    READY <= '0';                                                                     -- Keep READY low during finalization phase

                    temp_state := state_reg;                                                          -- Copy current 320-bit state to temporary variable
                    temp_state(255 downto 128) := state_reg(255 downto 128) xor key_internal_reg;     -- Inject secret key into Capacity words S2||S3 via XOR

                    perm_state_in  <= temp_state;                                 -- Pass key-injected state to permutation module
                    perm_round_sel <= '1';                                        -- Select 12-round mode (p[12]) for finalization
                    perm_start     <= '1';                                        -- Trigger 1-cycle START pulse for permutation engine
                    current_top_state <= WAIT_FINAL_PERM;                         -- Move to wait state for p[12] completion
					
                when WAIT_FINAL_PERM =>                                           -- Wait for final Ascon-p[12].
                    READY <= '0';                                                 -- Keep READY low while permutation engine is running

                    if perm_done = '1' then                                                               -- Wait for 12-round permutation to finish
                        TAG <= internal128_to_ext(perm_state_out(319 downto 192) xor key_internal_reg);   -- Calculate Tag: T = (S3||S4) XOR Key, then convert to Big-Endian output order
                        DONE  <= '1';                                                                     -- Raise 1-cycle DONE signal indicating TAG is ready and transaction is complete
                        READY <= '1';                                                                     -- Raise READY signal to accept new transaction
                        current_top_state <= FINISH;                                                      -- Transition to FINISH state
                    end if;
					
                when FINISH =>                                                    -- Return cleanly to IDLE for the next transaction.
                    READY <= '1';                                                 -- Maintain READY high for the next transaction
                    DONE  <= '0';                                                 -- Clear 1-cycle DONE pulse
                    current_top_state <= IDLE;                                    -- Return state machine to IDLE

                when others =>
                    current_top_state <= IDLE;                                    -- Safe fallback recovery state
                    READY <= '1';

            end case;
        end if;
    end process;

end Behavioral;

library IEEE;                                                                               --Defining Library Usage                                      
		use IEEE.std_logic_1164.all;
		use IEEE.numeric_std.all;

entity wrapper is                                                                           --Definition of the component's external interface (inputs and outputs)
    port 
	(
        CLK      : in  std_logic;
        RESET    : in  std_logic;
        TO_READ  : in  std_logic;
        TO_WRITE : in  std_logic;
        ADDRESS  : in  std_logic_vector(5 downto 0);
        DATA_IN  : in  std_logic_vector(7 downto 0);
        DATA_OUT : out std_logic_vector(7 downto 0)
    );
end entity;

architecture wrapper_ARC of wrapper is                                                                   --Definition of Registers, Signals, and FSM States.
    signal reg_key, reg_nonce, reg_data_in : std_logic_vector(127 downto 0) := (others => '0');
    signal reg_data_out, reg_tag : std_logic_vector(127 downto 0) := (others => '0');
    signal key_written, nonce_written, data_written : std_logic_vector(15 downto 0) := (others => '0');  --Write Buffer Fill Check.

    signal write_sync1, write_sync2, write_prev : std_logic := '0';                                      --The Two-Stage Synchronization Mechanism.
    signal read_sync1, read_sync2, read_prev : std_logic := '0';                                         --First sample, second sample, saving the previous value.

    signal ascon_start : std_logic := '0';                                                          --When the wrapper wants to invoke the ASCON core
    signal ascon_ready, ascon_done : std_logic;                                                     --ASCON message to Wrapper: Additional block available / End of operation
    signal ascon_data_out, ascon_tag_out : std_logic_vector(127 downto 0);
    signal block_bytes : unsigned(4 downto 0) := (others => '0');                                   --The number of valid houses in the current block.
    signal block_is_ad, block_is_last, init_has_ad : std_logic := '0';                              --`init_has_ad` indicates, during the initialization phase, whether Associated Data is present.
    signal data_bytes_latched : unsigned(4 downto 0) := (others => '0');
    signal is_ad_latched, is_last_latched : std_logic := '0';
    signal result_bytes : unsigned(4 downto 0) := (others => '0');
    signal result_valid, transaction_done, transaction_started, error_flag : std_logic := '0';
    signal reg_output_byte : std_logic_vector(7 downto 0) := (others => '0');



    type WrapperState is 
	    (
		 IDLE,                                          --Waiting for commands from the Raspberry Pi
		 START_INIT,                                    --Sending a reset command to ASCON
		 WAIT_INIT_LOW,                                 --Waiting for READY to drop to 0
		 WAIT_INIT_HIGH,                                --Waiting for READY to return to 1
		 START_BLOCK,
		 WAIT_BLOCK_LOW,
		 WAIT_BLOCK_HIGH
		);
    signal state : WrapperState := IDLE;
begin
    DATA_OUT <= reg_output_byte;

    u_ascon : entity work.ASCON_TOP_LEVEL
        port map                                       --The physical connection to the ASCON core,
		(
            CLK => CLK,
			RESET => RESET,
			START => ascon_start,
            KEY => reg_key,
			NONCE => reg_nonce,
			DATA_IN => reg_data_in,
            DATA_BYTES => data_bytes_latched,
            PROCESS_AD => init_has_ad,
            IS_LAST => is_last_latched,
            DATA_OUT => ascon_data_out,
			TAG => ascon_tag_out,
            READY => ascon_ready,
			DONE => ascon_done
        );

    process(CLK)
    begin                                                                --Implementation of the two-stage synchronization of control signals originating from the Raspberry Pi.
        if rising_edge(CLK) then
            if RESET = '1' then
                write_sync1 <= '0'; write_sync2 <= '0'; write_prev <= '0';
                read_sync1 <= '0'; read_sync2 <= '0'; read_prev <= '0';
            else
                write_sync1 <= TO_WRITE;
				write_sync2 <= write_sync1;
				write_prev <= write_sync2;
				
                read_sync1 <= TO_READ;
				read_sync2 <= read_sync1;
				read_prev <= read_sync2;
            end if;
        end if;
    end process;

    process(CLK)                                                             --Defining Variables
        variable a : integer range 0 to 63;
        variable idx : integer range 0 to 15;
        variable status_byte : std_logic_vector(7 downto 0);              --An auxiliary variable. Each of its bits represents different information about the system's state.
        variable all_bytes_written : boolean;
		
    begin
        if rising_edge(CLK) then
            if RESET = '1' then                                                                  --System Reset Check
                reg_key <= (others => '0'); reg_nonce <= (others => '0');
                reg_data_in <= (others => '0'); reg_data_out <= (others => '0');
                reg_tag <= (others => '0');
                key_written <= (others => '0'); nonce_written <= (others => '0');
                data_written <= (others => '0');
                block_bytes <= (others => '0'); data_bytes_latched <= (others => '0');
                block_is_ad <= '0'; block_is_last <= '0'; init_has_ad <= '0';
                is_ad_latched <= '0'; is_last_latched <= '0';
                result_bytes <= (others => '0');
                result_valid <= '0'; transaction_done <= '0';
                transaction_started <= '0'; error_flag <= '0';
                reg_output_byte <= (others => '0');


                ascon_start <= '0'; state <= IDLE;
            else
                ascon_start <= '0';
                a := to_integer(unsigned(ADDRESS));

                -- Read address map:
                -- Output: ciphertext 0..15, tag 16..31, status 49, result length 53.
                if read_sync2 = '1' and read_prev = '0' then                                                     --Watch startup following the two-step synchronization
                    if a <= 15 then
                        idx := a;
                        for i in 0 to 15 loop
                            if i = idx then
                                reg_output_byte <= reg_data_out(127-8*i downto 120-8*i);                         --Reading a byte from DATA_OUT
                            end if;
                        end loop;
                    elsif a <= 31 then
                        idx := a-16;
                        for i in 0 to 15 loop
                            if i = idx then
                                reg_output_byte <= reg_tag(127-8*i downto 120-8*i);                              --Read a byte from reg_tag
                            end if;
                        end loop;
                    elsif a = 49 then                                                                            --Reading the status register
                        status_byte := (others => '0');
                        if state = IDLE and ascon_ready = '1' then
						    status_byte(0) := '1';
						end if;
                        status_byte(1) := result_valid;
                        status_byte(2) := transaction_done;
                        status_byte(3) := error_flag;
                        reg_output_byte <= status_byte;                                                        --Preserving status upon exit
                    elsif a = 53 then                                    
                        reg_output_byte <= "000" & std_logic_vector(result_bytes);                             --Reading the number of valid bytes
                    else
                        reg_output_byte <= (others => '0');                                                     --Handling an undefined read address
                    end if;
                end if;


                case state is
                    when IDLE =>
                        if write_sync2 = '1' and write_prev = '0' then                                    --Watch startup following the two-step synchronization
                            if a <= 15 then
                                idx := a;
                                for i in 0 to 15 loop
                                    if i = idx then
                                        reg_key(127-8*i downto 120-8*i) <= DATA_IN;                       --Writing a byte to a key
                                        key_written(i) <= '1';
                                    end if;
                                end loop;
                            elsif a <= 31 then
                                idx := a-16;
                                for i in 0 to 15 loop
                                    if i = idx then
                                        reg_nonce(127-8*i downto 120-8*i) <= DATA_IN;
                                        nonce_written(i) <= '1';                                          --Writing a byte to a nonce
                                    end if;
                                end loop;
                            elsif a <= 47 then
                                idx := a-32;
                                for i in 0 to 15 loop
                                    if i = idx then
                                        reg_data_in(127-8*i downto 120-8*i) <= DATA_IN;                   --Writing a byte to DATA_IN
                                        data_written(i) <= '1';
                                    end if;
                                end loop;
                            elsif a = 50 then                                                             --Defining the number of bytes in a block
                                if unsigned(DATA_IN(4 downto 0)) <= to_unsigned(16, 5) then               --If the number of bytes is within the range, then it keeps it.
                                    block_bytes <= unsigned(DATA_IN(4 downto 0));
                                else
                                    error_flag <= '1';
                                end if;
                            elsif a = 51 then                                                              --Defining the block type and AD data
                                block_is_ad <= DATA_IN(0);
                                block_is_last <= DATA_IN(1);
                            elsif a = 52 then                                                               --Notification of AD presence as early as the boot stage
                                init_has_ad <= DATA_IN(0);
                            elsif a = 48 then                                                               --ASCON Initialization Command
                                if DATA_IN = x"01" then                                                     --Starting a new transaction
                                    if key_written = x"FFFF" and nonce_written = x"FFFF" and ascon_ready = '1' then
                                        transaction_started <= '1';                                         --Preparing the transaction status
										transaction_done <= '0';
                                        result_valid <= '0';
										error_flag <= '0';

                                        state <= START_INIT;
                                    else
                                        error_flag <= '1';
                                    end if;
                                elsif DATA_IN = x"02" then                                                  --Block processing command
                                    all_bytes_written := true;
                                    for i in 0 to 15 loop
                                        if i < to_integer(block_bytes) and data_written(i) = '0' then
                                            all_bytes_written := false;
                                        end if;
                                    end loop;
                                    if transaction_started = '1' and transaction_done = '0' and ascon_ready = '1' and to_integer(block_bytes) <= 16 and
                                       all_bytes_written and (block_bytes = to_unsigned(16,5) or block_is_last = '1') then
                                        data_bytes_latched <= block_bytes;
                                        is_ad_latched <= block_is_ad;
                                        is_last_latched <= block_is_last;
                                        result_valid <= '0';
                                        state <= START_BLOCK;
                                    else
                                        error_flag <= '1';
                                    end if;
                                else
                                    error_flag <= '1';
                                end if;
                            end if;
                        end if;
                    when START_INIT =>

                        ascon_start <= '1';
                        state <= WAIT_INIT_LOW;
                    when WAIT_INIT_LOW =>
                        if ascon_ready = '0' then
     						state <= WAIT_INIT_HIGH;
						end if;
                    when WAIT_INIT_HIGH =>
                        if ascon_ready = '1' then


                            state <= IDLE;
                        end if;
                    when START_BLOCK =>

                        ascon_start <= '1';
                        state <= WAIT_BLOCK_LOW;
                    when WAIT_BLOCK_LOW =>
                        if ascon_ready = '0' then
						    state <= WAIT_BLOCK_HIGH;
					    end if;
                    when WAIT_BLOCK_HIGH =>
                        if ascon_ready = '1' then
                            if is_ad_latched = '0' then
                                reg_data_out <= ascon_data_out;
                                result_bytes <= data_bytes_latched;
                                result_valid <= '1';
                            end if;
                            if ascon_done = '1' then
                                reg_tag <= ascon_tag_out;
                                transaction_done <= '1';
                            end if;


                            data_written <= (others => '0');
                            reg_data_in <= (others => '0');
                            state <= IDLE;
                        end if;
                end case;
            end if;
        end if;
    end process;
end architecture;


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

