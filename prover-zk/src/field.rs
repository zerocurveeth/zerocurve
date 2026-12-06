//! KoalaBear prime field F_p (p = 2^31 - 2^24 + 1 = 0x7f000001),
//! quartic binomial extension F_{p^4} = F_p[X]/(X^4 - 3),
//! and radix-2 Cooley-Tukey NTT / INTT over two-adic multiplicative subgroups.

pub const MODULUS: u32 = 0x7f00_0001; // 2,130,706,433
pub const MODULUS_U64: u64 = 0x7f00_0001;
pub const W: u32 = 3;
pub const TWO_ADICITY: usize = 24;
pub const INV_TWO: u32 = 1_065_353_217;
pub const DTH_ROOT: u32 = 2_113_994_754; // 0x7e010002

pub const TWO_ADIC_GENERATORS: [u32; 25] = [
    0x0000_0001,
    0x7f00_0000,
    0x7e01_0002,
    0x6832_fe4a,
    0x08db_d69c,
    0x0a28_f031,
    0x5c4a_5b99,
    0x29b7_5a80,
    0x1766_8b8a,
    0x27ad_539b,
    0x334d_48c7,
    0x7744_959c,
    0x768f_c6fa,
    0x3039_64b2,
    0x3e68_7d4d,
    0x45a6_0e61,
    0x6e2f_4d7a,
    0x163b_d499,
    0x6c4a_8a45,
    0x143e_f899,
    0x514d_dcad,
    0x484e_f19b,
    0x205d_63c3,
    0x68e7_dd49,
    0x6ac4_9f88,
];

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct F(pub u32);

impl F {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const NEG_ONE: Self = Self(MODULUS - 1);

    #[inline(always)]
    pub const fn new(v: u32) -> Self {
        Self(v % MODULUS)
    }

    #[inline(always)]
    pub const fn from_canonical(v: u32) -> Self {
        debug_assert!(v < MODULUS);
        Self(v)
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        let s = self.0 + rhs.0;
        Self(if s >= MODULUS { s - MODULUS } else { s })
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        Self(if self.0 >= rhs.0 {
            self.0 - rhs.0
        } else {
            self.0 + MODULUS - rhs.0
        })
    }

    #[inline(always)]
    pub const fn neg(self) -> Self {
        Self(if self.0 == 0 { 0 } else { MODULUS - self.0 })
    }

    #[inline(always)]
    pub const fn mul(self, rhs: Self) -> Self {
        Self(((self.0 as u64 * rhs.0 as u64) % MODULUS_U64) as u32)
    }

    #[inline(always)]
    pub const fn square(self) -> Self {
        self.mul(self)
    }

    #[inline(always)]
    pub const fn cube(self) -> Self {
        self.square().mul(self)
    }

    pub const fn pow(self, mut exp: u64) -> Self {
        let mut res = Self::ONE;
        let mut base = self;
        while exp > 0 {
            if (exp & 1) != 0 {
                res = res.mul(base);
            }
            exp >>= 1;
            if exp > 0 {
                base = base.square();
            }
        }
        res
    }

    pub const fn inv(self) -> Self {
        assert!(self.0 != 0, "KoalaBear zero inverse");
        self.pow((MODULUS - 2) as u64)
    }

    #[inline(always)]
    pub const fn two_adic_generator(log_size: usize) -> Self {
        Self(TWO_ADIC_GENERATORS[log_size])
    }
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct EF4(pub [F; 4]);

impl EF4 {
    pub const ZERO: Self = Self([F::ZERO; 4]);
    pub const ONE: Self = Self([F::ONE, F::ZERO, F::ZERO, F::ZERO]);

    #[inline(always)]
    pub const fn from_base(v: F) -> Self {
        Self([v, F::ZERO, F::ZERO, F::ZERO])
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0].add(rhs.0[0]),
            self.0[1].add(rhs.0[1]),
            self.0[2].add(rhs.0[2]),
            self.0[3].add(rhs.0[3]),
        ])
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        Self([
            self.0[0].sub(rhs.0[0]),
            self.0[1].sub(rhs.0[1]),
            self.0[2].sub(rhs.0[2]),
            self.0[3].sub(rhs.0[3]),
        ])
    }

    #[inline(always)]
    pub const fn mul_base(self, s: F) -> Self {
        Self([
            self.0[0].mul(s),
            self.0[1].mul(s),
            self.0[2].mul(s),
            self.0[3].mul(s),
        ])
    }

    #[inline(always)]
    pub const fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0].0 as u128;
        let a1 = self.0[1].0 as u128;
        let a2 = self.0[2].0 as u128;
        let a3 = self.0[3].0 as u128;
        let b0 = rhs.0[0].0 as u128;
        let b1 = rhs.0[1].0 as u128;
        let b2 = rhs.0[2].0 as u128;
        let b3 = rhs.0[3].0 as u128;
        let m = MODULUS_U64 as u128;

        let c0 = (a0 * b0 + 3 * (a1 * b3 + a2 * b2 + a3 * b1)) % m;
        let c1 = (a0 * b1 + a1 * b0 + 3 * (a2 * b3 + a3 * b2)) % m;
        let c2 = (a0 * b2 + a1 * b1 + a2 * b0 + 3 * (a3 * b3)) % m;
        let c3 = (a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0) % m;

        Self([
            F::from_canonical(c0 as u32),
            F::from_canonical(c1 as u32),
            F::from_canonical(c2 as u32),
            F::from_canonical(c3 as u32),
        ])
    }

    #[inline(always)]
    pub const fn square(self) -> Self {
        self.mul(self)
    }

    #[inline(always)]
    pub const fn cube(self) -> Self {
        self.square().mul(self)
    }

    pub const fn frobenius(self) -> Self {
        let z = F::from_canonical(DTH_ROOT);
        let z2 = z.square();
        let z3 = z2.mul(z);
        Self([
            self.0[0],
            self.0[1].mul(z),
            self.0[2].mul(z2),
            self.0[3].mul(z3),
        ])
    }

    pub const fn inv(self) -> Self {
        assert!(
            self.0[0].0 != 0 || self.0[1].0 != 0 || self.0[2].0 != 0 || self.0[3].0 != 0,
            "EF4 zero inverse"
        );
        let p1 = self.frobenius();
        let p2 = p1.mul(self).frobenius();
        let p3 = p2.mul(self).frobenius();

        let w_coeff = self.0[1]
            .mul(p3.0[3])
            .add(self.0[2].mul(p3.0[2]))
            .add(self.0[3].mul(p3.0[1]));
        let norm = self.0[0]
            .mul(p3.0[0])
            .add(F::from_canonical(W).mul(w_coeff));
        p3.mul_base(norm.inv())
    }

    /// Encode as 16 big-endian bytes (4 x u32 BE), matching Solidity KoalaBearExt4 packed layout.
    pub fn to_be_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.0[i].0.to_be_bytes());
        }
        out
    }

    /// Encode as 16 little-endian bytes (4 x u32 LE) for KeccakTranscript observation.
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.0[i].0.to_le_bytes());
        }
        out
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let mut c = [F::ZERO; 4];
        for i in 0..4 {
            let v = u32::from_be_bytes([
                bytes[4 * i],
                bytes[4 * i + 1],
                bytes[4 * i + 2],
                bytes[4 * i + 3],
            ]);
            if v >= MODULUS {
                return None;
            }
            c[i] = F::from_canonical(v);
        }
        Some(Self(c))
    }
}

pub fn batch_inv_f(vals: &[F]) -> Vec<F> {
    let n = vals.len();
    if n == 0 {
        return vec![];
    }
    let mut prefix = Vec::with_capacity(n);
    prefix.push(vals[0]);
    for i in 1..n {
        prefix.push(prefix[i - 1].mul(vals[i]));
    }
    let mut inv_all = prefix[n - 1].inv();
    let mut out = vec![F::ZERO; n];
    for i in (1..n).rev() {
        out[i] = inv_all.mul(prefix[i - 1]);
        inv_all = inv_all.mul(vals[i]);
    }
    out[0] = inv_all;
    out
}

pub fn batch_inv_ef4(vals: &[EF4]) -> Vec<EF4> {
    let n = vals.len();
    if n == 0 {
        return vec![];
    }
    let mut prefix = Vec::with_capacity(n);
    prefix.push(vals[0]);
    for i in 1..n {
        prefix.push(prefix[i - 1].mul(vals[i]));
    }
    let mut inv_all = prefix[n - 1].inv();
    let mut out = vec![EF4::ZERO; n];
    for i in (1..n).rev() {
        out[i] = inv_all.mul(prefix[i - 1]);
        inv_all = inv_all.mul(vals[i]);
    }
    out[0] = inv_all;
    out
}

/// In-place radix-2 Cooley-Tukey NTT over F_p.
pub fn ntt_f(a: &mut [F], inverse: bool) {
    let n = a.len();
    assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros() as usize;

    // Bit-reversal permutation
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }

    for s in 1..=log_n {
        let m = 1usize << s;
        let half = m >> 1;
        let mut w_m = F::two_adic_generator(s);
        if inverse {
            w_m = w_m.inv();
        }
        let mut twiddles = Vec::with_capacity(half);
        let mut w = F::ONE;
        for _ in 0..half {
            twiddles.push(w);
            w = w.mul(w_m);
        }
        for k in (0..n).step_by(m) {
            for i in 0..half {
                let t = twiddles[i].mul(a[k + i + half]);
                let u = a[k + i];
                a[k + i] = u.add(t);
                a[k + i + half] = u.sub(t);
            }
        }
    }

    if inverse {
        let inv_n = F::new(n as u32).inv();
        for x in a.iter_mut() {
            *x = x.mul(inv_n);
        }
    }
}

/// In-place radix-2 Cooley-Tukey NTT over EF4 (base-field roots of unity).
pub fn ntt_ef4(a: &mut [EF4], inverse: bool) {
    let n = a.len();
    assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros() as usize;

    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }

    for s in 1..=log_n {
        let m = 1usize << s;
        let half = m >> 1;
        let mut w_m = F::two_adic_generator(s);
        if inverse {
            w_m = w_m.inv();
        }
        let mut twiddles = Vec::with_capacity(half);
        let mut w = F::ONE;
        for _ in 0..half {
            twiddles.push(w);
            w = w.mul(w_m);
        }
        for k in (0..n).step_by(m) {
            for i in 0..half {
                let t = a[k + i + half].mul_base(twiddles[i]);
                let u = a[k + i];
                a[k + i] = u.add(t);
                a[k + i + half] = u.sub(t);
            }
        }
    }

    if inverse {
        let inv_n = F::new(n as u32).inv();
        for x in a.iter_mut() {
            *x = x.mul_base(inv_n);
        }
    }
}

/// Evaluate monomial base polynomial `coeffs` on shifted coset `shift * <omega_m>` of size `m`.
pub fn coset_eval_f(coeffs: &[F], m: usize, shift: F) -> Vec<F> {
    assert!(m >= coeffs.len() && m.is_power_of_two());
    let mut buf = vec![F::ZERO; m];
    let mut s_pow = F::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        buf[i] = c.mul(s_pow);
        s_pow = s_pow.mul(shift);
    }
    ntt_f(&mut buf, false);
    buf
}

/// Evaluate monomial EF4 polynomial `coeffs` on shifted coset `shift * <omega_m>` of size `m`.
pub fn coset_eval_ef4(coeffs: &[EF4], m: usize, shift: F) -> Vec<EF4> {
    assert!(m >= coeffs.len() && m.is_power_of_two());
    let mut buf = vec![EF4::ZERO; m];
    let mut s_pow = F::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        buf[i] = c.mul_base(s_pow);
        s_pow = s_pow.mul(shift);
    }
    ntt_ef4(&mut buf, false);
    buf
}

/// Interpolate monomial EF4 polynomial from evaluations on shifted coset `shift * <omega_m>`.
pub fn coset_interp_ef4(evals: &[EF4], shift: F) -> Vec<EF4> {
    let mut buf = evals.to_vec();
    ntt_ef4(&mut buf, true);
    let inv_shift = shift.inv();
    let mut s_pow = F::ONE;
    for x in buf.iter_mut() {
        *x = x.mul_base(s_pow);
        s_pow = s_pow.mul(inv_shift);
    }
    buf
}

/// Evaluate base polynomial at EF4 point `z` via Horner's method.
pub fn eval_base_poly_at_ef4(coeffs: &[F], z: EF4) -> EF4 {
    let mut acc = EF4::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(z).add(EF4::from_base(c));
    }
    acc
}

/// Evaluate EF4 polynomial at EF4 point `z` via Horner's method.
pub fn eval_ef4_poly_at_ef4(coeffs: &[EF4], z: EF4) -> EF4 {
    let mut acc = EF4::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(z).add(c);
    }
    acc
}

/// Evaluate EF4 polynomial at base point `x` via Horner's method.
pub fn eval_ef4_poly_at_base(coeffs: &[EF4], x: F) -> EF4 {
    let mut acc = EF4::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul_base(x).add(c);
    }
    acc
}
