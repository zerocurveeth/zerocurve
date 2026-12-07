//! KoalaBear prime field F_p (p = 2^31 - 2^24 + 1 = 0x7f000001),
//! sextic cyclotomic extension F_{p^6} = F_p[X]/(X^6 - X^3 + 1),
//! and radix-2 Cooley-Tukey NTT / INTT over two-adic multiplicative subgroups.

pub const MODULUS: u32 = 0x7f00_0001; // 2,130,706,433
pub const MODULUS_U64: u64 = 0x7f00_0001;
pub const W: u32 = 3;
pub const TWO_ADICITY: usize = 24;
pub const INV_TWO: u32 = 1_065_353_217;
pub const EXT_DEGREE: usize = 6;
pub const EXT_BYTES: usize = 24;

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

/// Degree-6 extension field F_{p^6} = F_p[X] / (X^6 - X^3 + 1) over KoalaBear.
/// Because p == 11 (mod 18) has multiplicative order 6 mod 18, Phi_18(X) = X^6 - X^3 + 1 is irreducible.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct EF6(pub [F; 6]);

impl EF6 {
    pub const ZERO: Self = Self([F::ZERO; 6]);
    pub const ONE: Self = Self([F::ONE, F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO]);

    #[inline(always)]
    pub const fn from_base(v: F) -> Self {
        Self([v, F::ZERO, F::ZERO, F::ZERO, F::ZERO, F::ZERO])
    }

    #[inline(always)]
    pub const fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0].add(rhs.0[0]),
            self.0[1].add(rhs.0[1]),
            self.0[2].add(rhs.0[2]),
            self.0[3].add(rhs.0[3]),
            self.0[4].add(rhs.0[4]),
            self.0[5].add(rhs.0[5]),
        ])
    }

    #[inline(always)]
    pub const fn sub(self, rhs: Self) -> Self {
        Self([
            self.0[0].sub(rhs.0[0]),
            self.0[1].sub(rhs.0[1]),
            self.0[2].sub(rhs.0[2]),
            self.0[3].sub(rhs.0[3]),
            self.0[4].sub(rhs.0[4]),
            self.0[5].sub(rhs.0[5]),
        ])
    }

    #[inline(always)]
    pub const fn neg(self) -> Self {
        Self([
            self.0[0].neg(),
            self.0[1].neg(),
            self.0[2].neg(),
            self.0[3].neg(),
            self.0[4].neg(),
            self.0[5].neg(),
        ])
    }

    #[inline(always)]
    pub const fn mul_base(self, s: F) -> Self {
        Self([
            self.0[0].mul(s),
            self.0[1].mul(s),
            self.0[2].mul(s),
            self.0[3].mul(s),
            self.0[4].mul(s),
            self.0[5].mul(s),
        ])
    }

    #[inline(always)]
    pub const fn mul(self, rhs: Self) -> Self {
        let a0 = self.0[0].0 as u128;
        let a1 = self.0[1].0 as u128;
        let a2 = self.0[2].0 as u128;
        let a3 = self.0[3].0 as u128;
        let a4 = self.0[4].0 as u128;
        let a5 = self.0[5].0 as u128;

        let b0 = rhs.0[0].0 as u128;
        let b1 = rhs.0[1].0 as u128;
        let b2 = rhs.0[2].0 as u128;
        let b3 = rhs.0[3].0 as u128;
        let b4 = rhs.0[4].0 as u128;
        let b5 = rhs.0[5].0 as u128;

        let m = MODULUS_U64 as u128;
        let m2 = m * m;

        let c0 = a0 * b0;
        let c1 = a0 * b1 + a1 * b0;
        let c2 = a0 * b2 + a1 * b1 + a2 * b0;
        let c3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
        let c4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;
        let c5 = a0 * b5 + a1 * b4 + a2 * b3 + a3 * b2 + a4 * b1 + a5 * b0;
        let c6 = a1 * b5 + a2 * b4 + a3 * b3 + a4 * b2 + a5 * b1;
        let c7 = a2 * b5 + a3 * b4 + a4 * b3 + a5 * b2;
        let c8 = a3 * b5 + a4 * b4 + a5 * b3;
        let c9 = a4 * b5 + a5 * b4;
        let c10 = a5 * b5;

        // X^6 = X^3 - 1, X^9 = -1
        let r0 = (c0 + 7 * m2 - c6 - c9) % m;
        let r1 = (c1 + 5 * m2 - c7 - c10) % m;
        let r2 = (c2 + 3 * m2 - c8) % m;
        let r3 = (c3 + c6) % m;
        let r4 = (c4 + c7) % m;
        let r5 = (c5 + c8) % m;

        Self([
            F::from_canonical(r0 as u32),
            F::from_canonical(r1 as u32),
            F::from_canonical(r2 as u32),
            F::from_canonical(r3 as u32),
            F::from_canonical(r4 as u32),
            F::from_canonical(r5 as u32),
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

    /// Frobenius endomorphism phi(a) = a^p (p == 11 mod 18, zero multiplications).
    #[inline(always)]
    pub const fn frobenius(self) -> Self {
        let a = self.0;
        Self([
            a[0].add(a[3]),
            a[5],
            a[1].add(a[4]).neg(),
            a[3].neg(),
            a[2],
            a[4],
        ])
    }

    /// Frobenius^3 involution phi^3(a) = a^(p^3) (zero multiplications).
    #[inline(always)]
    pub const fn frobenius3(self) -> Self {
        let a = self.0;
        Self([
            a[0].add(a[3]),
            a[2],
            a[1],
            a[3].neg(),
            a[2].add(a[5]).neg(),
            a[1].add(a[4]).neg(),
        ])
    }

    /// Exact multiplicative inverse using 3 EF6 muls + 1 norm dot product + 1 F::inv + 1 mul_base.
    pub const fn inv(self) -> Self {
        assert!(
            self.0[0].0 != 0
                || self.0[1].0 != 0
                || self.0[2].0 != 0
                || self.0[3].0 != 0
                || self.0[4].0 != 0
                || self.0[5].0 != 0,
            "EF6 zero inverse"
        );
        let f3a = self.frobenius3();
        let b = self.mul(f3a);
        let fb = b.frobenius();
        let f2b = fb.frobenius();
        let t = fb.mul(f2b);

        // norm = (b * t)[0] = (c0 - c6 - c9) mod p
        let m = MODULUS_U64 as u128;
        let m2 = m * m;
        let b0 = b.0[0].0 as u128;
        let b1 = b.0[1].0 as u128;
        let b2 = b.0[2].0 as u128;
        let b3 = b.0[3].0 as u128;
        let b4 = b.0[4].0 as u128;
        let b5 = b.0[5].0 as u128;
        let t0 = t.0[0].0 as u128;
        let t1 = t.0[1].0 as u128;
        let t2 = t.0[2].0 as u128;
        let t3 = t.0[3].0 as u128;
        let t4 = t.0[4].0 as u128;
        let t5 = t.0[5].0 as u128;
        let c0 = b0 * t0;
        let c6 = b1 * t5 + b2 * t4 + b3 * t3 + b4 * t2 + b5 * t1;
        let c9 = b4 * t5 + b5 * t4;
        let norm = F::from_canonical(((c0 + 7 * m2 - c6 - c9) % m) as u32);
        let inv_norm = norm.inv();
        f3a.mul(t).mul_base(inv_norm)
    }

    /// Encode as 24 big-endian bytes (6 x u32 BE) for compact wire serialization.
    pub fn to_be_bytes(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        for i in 0..6 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.0[i].0.to_be_bytes());
        }
        out
    }

    /// Encode as 24 little-endian bytes (6 x u32 LE) for KeccakTranscript observation.
    pub fn to_le_bytes(self) -> [u8; 24] {
        let mut out = [0u8; 24];
        for i in 0..6 {
            out[4 * i..4 * i + 4].copy_from_slice(&self.0[i].0.to_le_bytes());
        }
        out
    }

    pub fn from_be_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 24 {
            return None;
        }
        let mut c = [F::ZERO; 6];
        for i in 0..6 {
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

pub fn batch_inv_ef6(vals: &[EF6]) -> Vec<EF6> {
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
    let mut out = vec![EF6::ZERO; n];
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

/// In-place radix-2 Cooley-Tukey NTT over EF6 (base-field roots of unity).
pub fn ntt_ef6(a: &mut [EF6], inverse: bool) {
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

/// Evaluate monomial EF6 polynomial `coeffs` on shifted coset `shift * <omega_m>` of size `m`.
pub fn coset_eval_ef6(coeffs: &[EF6], m: usize, shift: F) -> Vec<EF6> {
    assert!(m >= coeffs.len() && m.is_power_of_two());
    let mut buf = vec![EF6::ZERO; m];
    let mut s_pow = F::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        buf[i] = c.mul_base(s_pow);
        s_pow = s_pow.mul(shift);
    }
    ntt_ef6(&mut buf, false);
    buf
}

/// Interpolate monomial EF6 polynomial from evaluations on shifted coset `shift * <omega_m>`.
pub fn coset_interp_ef6(evals: &[EF6], shift: F) -> Vec<EF6> {
    let mut buf = evals.to_vec();
    ntt_ef6(&mut buf, true);
    let inv_shift = shift.inv();
    let mut s_pow = F::ONE;
    for x in buf.iter_mut() {
        *x = x.mul_base(s_pow);
        s_pow = s_pow.mul(inv_shift);
    }
    buf
}

/// Evaluate base polynomial at EF6 point `z` via Horner's method.
pub fn eval_base_poly_at_ef6(coeffs: &[F], z: EF6) -> EF6 {
    let mut acc = EF6::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(z).add(EF6::from_base(c));
    }
    acc
}

/// Evaluate EF6 polynomial at EF6 point `z` via Horner's method.
pub fn eval_ef6_poly_at_ef6(coeffs: &[EF6], z: EF6) -> EF6 {
    let mut acc = EF6::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul(z).add(c);
    }
    acc
}

/// Evaluate EF6 polynomial at base point `x` via Horner's method.
pub fn eval_ef6_poly_at_base(coeffs: &[EF6], x: F) -> EF6 {
    let mut acc = EF6::ZERO;
    for &c in coeffs.iter().rev() {
        acc = acc.mul_base(x).add(c);
    }
    acc
}
