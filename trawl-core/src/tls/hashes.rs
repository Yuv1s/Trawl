//! SHA-256 and SHA-384, and the key derivation TLS builds on them.

/// The first 64 bits of the fractional part of the cube roots of the first 80 primes. SHA-256
/// takes the top half of the first 64.
const ROUND: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];
const START_256: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a,
    0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];
const START_384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8, 0x629a_292a_367c_d507, 0x9159_015a_3070_dd17, 0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31, 0x8eb4_4a87_6858_1511, 0xdb0c_2e0d_64f9_8fa7, 0x47b5_481d_befa_4fa4,
];

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Hash {
    Sha256,
    Sha384,
}

macro_rules! rounds {
    ($state:ident, $block:ident, $word:ty, $count:literal, $constant:expr,
     [$a0:literal, $a1:literal, $a2:literal], [$e0:literal, $e1:literal, $e2:literal],
     [$s0:literal, $s1:literal, $s2:literal], [$t0:literal, $t1:literal, $t2:literal]) => {{
        let mut words = [0 as $word; $count];
        for (word, bytes) in words.iter_mut().zip($block.as_chunks().0) {
            *word = <$word>::from_be_bytes(*bytes);
        }
        for i in 16..$count {
            let (early, late) = (words[i - 15], words[i - 2]);
            let s0 = early.rotate_right($s0) ^ early.rotate_right($s1) ^ (early >> $s2);
            let s1 = late.rotate_right($t0) ^ late.rotate_right($t1) ^ (late >> $t2);
            words[i] = words[i - 16].wrapping_add(s0).wrapping_add(words[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *$state;
        for (i, &word) in words.iter().enumerate() {
            let s1 = e.rotate_right($e0) ^ e.rotate_right($e1) ^ e.rotate_right($e2);
            let s0 = a.rotate_right($a0) ^ a.rotate_right($a1) ^ a.rotate_right($a2);
            let one = h
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add($constant(i))
                .wrapping_add(word);
            let two = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(one), c, b, a, one.wrapping_add(two));
        }
        for (held, new) in $state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *held = held.wrapping_add(new);
        }
    }};
}

fn block_256(state: &mut [u32; 8], block: &[u8]) {
    let constant = |i: usize| (ROUND[i] >> 32) as u32;
    rounds!(state, block, u32, 64, constant, [2, 13, 22], [6, 11, 25], [7, 18, 3], [17, 19, 10]);
}

fn block_384(state: &mut [u64; 8], block: &[u8]) {
    let constant = |i: usize| ROUND[i];
    rounds!(state, block, u64, 80, constant, [28, 34, 39], [14, 18, 41], [1, 8, 7], [19, 61, 6]);
}

impl Hash {
    pub fn length(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }

    fn block(self) -> usize {
        match self {
            Hash::Sha256 => 64,
            Hash::Sha384 => 128,
        }
    }

    pub(super) fn of(self, data: &[u8]) -> Vec<u8> {
        let mut padded = data.to_vec();
        padded.push(0x80);
        // The length field is an eighth of a block, and no input here needs its top half.
        let size = self.block();
        let filled = (padded.len() + size / 8).next_multiple_of(size);
        padded.resize(filled - 8, 0);
        padded.extend_from_slice(&(data.len() as u64 * 8).to_be_bytes());
        let blocks = padded.chunks(size);
        match self {
            Hash::Sha256 => {
                let mut state = START_256;
                blocks.for_each(|block| block_256(&mut state, block));
                state.iter().flat_map(|word| word.to_be_bytes()).collect()
            }
            Hash::Sha384 => {
                let mut state = START_384;
                blocks.for_each(|block| block_384(&mut state, block));
                state[..6].iter().flat_map(|word| word.to_be_bytes()).collect()
            }
        }
    }

    pub(super) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut block = if key.len() > self.block() { self.of(key) } else { key.to_vec() };
        block.resize(self.block(), 0);
        let under = |pad: u8, data: &[u8]| {
            let start: Vec<u8> = block.iter().map(|byte| byte ^ pad).collect();
            self.of(&[&start, data].concat())
        };
        under(0x5c, &under(0x36, data))
    }

    /// HKDF-Expand-Label with no context (RFC 8446, 7.1). Every length TLS asks for here fits
    /// in one digest.
    pub fn expand_label(self, secret: &[u8], label: &str, length: usize) -> Vec<u8> {
        let label = [b"tls13 ", label.as_bytes()].concat();
        let info = [&(length as u16).to_be_bytes(), &[label.len() as u8][..], &label, &[0, 1]];
        let mut out = self.hmac(secret, &info.concat());
        out.truncate(length);
        out
    }

    /// The TLS 1.2 pseudorandom function (RFC 5246, 5).
    pub fn prf(self, secret: &[u8], label: &str, seed: &[u8], length: usize) -> Vec<u8> {
        let seed = [label.as_bytes(), seed].concat();
        let mut link = seed.clone();
        let mut out = Vec::new();
        while out.len() < length {
            link = self.hmac(secret, &link);
            out.extend(self.hmac(secret, &[&link[..], &seed].concat()));
        }
        out.truncate(length);
        out
    }
}
