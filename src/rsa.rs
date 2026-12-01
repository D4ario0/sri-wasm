//! The RSA public-key operation, `s^e mod n`, for checking signatures.
//!
//! Only public values go through here (signature, modulus, exponent), so there
//! is no secret to leak through timing; signing happens elsewhere (WebCrypto).
//! Montgomery multiplication (CIOS, 32-bit limbs) needs no division: R² mod n is
//! built by repeated doubling. RSA moduli are odd, which Montgomery requires.
//! Replaces `num-bigint`, which stays a dev-dependency to check this against.

type Limbs = Vec<u32>;

/// `base^exponent mod modulus`, all big-endian, the result as long as the
/// modulus. `None` for an even or trivial modulus, a zero exponent, or a base
/// not below the modulus.
pub fn mod_pow(base: &[u8], exponent: &[u8], modulus: &[u8]) -> Option<Vec<u8>> {
    let n = limbs(modulus);
    if n.is_empty() || n[0] & 1 == 0 || (n.len() == 1 && n[0] == 1) {
        return None;
    }
    let k = n.len();
    let mut a = limbs(base);
    if a.len() > k || compare(&pad(&a, k), &n) != core::cmp::Ordering::Less {
        return None;
    }
    a = pad(&a, k);
    let e = trim_bytes(exponent);
    if e.is_empty() {
        return None;
    }

    let n0_inv = neg_inverse(n[0]);
    let r2 = r_squared(&n);
    let a_mont = mont_mul(&a, &r2, &n, n0_inv);
    let mut x = a_mont.clone();
    // Left to right, skipping the exponent's leading 1 bit.
    let bits = e
        .iter()
        .flat_map(|&byte| (0..8).rev().map(move |i| (byte >> i) & 1 == 1));
    let mut started = false;
    for bit in bits {
        if !started {
            started = bit;
            continue;
        }
        x = mont_mul(&x, &x, &n, n0_inv);
        if bit {
            x = mont_mul(&x, &a_mont, &n, n0_inv);
        }
    }
    let mut one = vec![0u32; k];
    one[0] = 1;
    let result = mont_mul(&x, &one, &n, n0_inv);

    let bytes: Vec<u8> = result.iter().rev().flat_map(|l| l.to_be_bytes()).collect();
    Some(bytes[bytes.len() - modulus.len()..].to_vec())
}

/// Big-endian bytes to little-endian limbs, without high zero limbs.
fn limbs(bytes: &[u8]) -> Limbs {
    let bytes = trim_bytes(bytes);
    let mut out: Limbs = bytes
        .rchunks(4)
        .map(|c| c.iter().fold(0u32, |acc, &b| (acc << 8) | u32::from(b)))
        .collect();
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn trim_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn pad(a: &[u32], k: usize) -> Limbs {
    let mut out = a.to_vec();
    out.resize(k, 0);
    out
}

fn compare(a: &[u32], b: &[u32]) -> core::cmp::Ordering {
    debug_assert_eq!(a.len(), b.len());
    a.iter().rev().cmp(b.iter().rev())
}

/// `a -= b`, same length, `a >= b`.
fn sub_in_place(a: &mut [u32], b: &[u32]) {
    let mut borrow = 0u64;
    for (x, &y) in a.iter_mut().zip(b) {
        let d = u64::from(*x)
            .wrapping_sub(u64::from(y))
            .wrapping_sub(borrow);
        *x = d as u32;
        borrow = (d >> 63) & 1;
    }
}

/// `-n0⁻¹ mod 2³²` by Newton's iteration (n0 odd).
fn neg_inverse(n0: u32) -> u32 {
    let mut inv: u32 = 1;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// R² mod n with R = 2^(32k): start from 1 and double 64k times, reducing each time.
fn r_squared(n: &[u32]) -> Limbs {
    let k = n.len();
    let mut x = vec![0u32; k];
    x[0] = 1;
    for _ in 0..64 * k {
        let mut carry = 0u32;
        for limb in x.iter_mut() {
            let next = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if carry == 1 || compare(&x, n) != core::cmp::Ordering::Less {
            sub_in_place(&mut x, n);
        }
    }
    x
}

/// a·b·R⁻¹ mod n (CIOS), with a, b < n.
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0_inv: u32) -> Limbs {
    let k = n.len();
    let mut t = vec![0u32; k + 2];
    for &bi in b {
        let mut carry = 0u64;
        for j in 0..k {
            let s = u64::from(t[j]) + u64::from(a[j]) * u64::from(bi) + carry;
            t[j] = s as u32;
            carry = s >> 32;
        }
        let s = u64::from(t[k]) + carry;
        t[k] = s as u32;
        t[k + 1] = (s >> 32) as u32;

        let m = t[0].wrapping_mul(n0_inv);
        let s = u64::from(t[0]) + u64::from(m) * u64::from(n[0]);
        let mut carry = s >> 32;
        for j in 1..k {
            let s = u64::from(t[j]) + u64::from(m) * u64::from(n[j]) + carry;
            t[j - 1] = s as u32;
            carry = s >> 32;
        }
        let s = u64::from(t[k]) + carry;
        t[k - 1] = s as u32;
        t[k] = t[k + 1] + (s >> 32) as u32;
    }
    let mut out = t[..k].to_vec();
    if t[k] != 0 || compare(&out, n) != core::cmp::Ordering::Less {
        sub_in_place(&mut out, n);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;

    /// Deterministic xorshift, so failures reproduce.
    struct Rng(u64);
    impl Rng {
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n)
                .map(|_| {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    self.0 as u8
                })
                .collect()
        }
    }

    fn oracle(base: &[u8], exp: &[u8], modulus: &[u8]) -> Vec<u8> {
        let r = BigUint::from_bytes_be(base)
            .modpow(
                &BigUint::from_bytes_be(exp),
                &BigUint::from_bytes_be(modulus),
            )
            .to_bytes_be();
        let mut out = vec![0u8; modulus.len() - r.len()];
        out.extend(r);
        out
    }

    #[test]
    fn matches_num_bigint_on_random_inputs() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for len in [
            1, 2, 3, 4, 5, 7, 8, 9, 16, 31, 32, 33, 64, 127, 128, 256, 257, 384, 512,
        ] {
            for _ in 0..if len > 128 { 3 } else { 20 } {
                let mut n = rng.bytes(len);
                n[0] |= 0x80; // full length
                *n.last_mut().unwrap() |= 1; // odd
                if len == 1 && n[0] == 1 {
                    continue;
                }
                let mut a = rng.bytes(len);
                a[0] &= 0x7f; // below n
                for e in [
                    vec![1],
                    vec![3],
                    vec![1, 0, 1],
                    rng.bytes(4),
                    rng.bytes(len.min(8)),
                ] {
                    if trim_bytes(&e).is_empty() {
                        continue;
                    }
                    assert_eq!(
                        mod_pow(&a, &e, &n).unwrap(),
                        oracle(&a, &e, &n),
                        "len {len}"
                    );
                }
            }
        }
    }

    #[test]
    fn handles_edges() {
        let n = [0xff, 0xff, 0xff, 0xfb]; // odd
        assert_eq!(mod_pow(&[0], &[1, 0, 1], &n).unwrap(), [0, 0, 0, 0]);
        assert_eq!(mod_pow(&[1], &[1, 0, 1], &n).unwrap(), [0, 0, 0, 1]);
        // n - 1 squared is 1.
        assert_eq!(
            mod_pow(&[0xff, 0xff, 0xff, 0xfa], &[2], &n).unwrap(),
            [0, 0, 0, 1]
        );
        // Leading zero bytes in the modulus keep the output length.
        assert_eq!(mod_pow(&[2], &[3], &[0, 0, 0x0b]).unwrap(), [0, 0, 8]);
    }

    #[test]
    fn refuses_invalid_inputs() {
        assert_eq!(mod_pow(&[2], &[3], &[0x10]), None); // even modulus
        assert_eq!(mod_pow(&[0], &[3], &[1]), None); // modulus 1
        assert_eq!(mod_pow(&[2], &[3], &[]), None);
        assert_eq!(mod_pow(&[2], &[0, 0], &[0x0b]), None); // zero exponent
        assert_eq!(mod_pow(&[0x0b], &[3], &[0x0b]), None); // base not below modulus
        assert_eq!(mod_pow(&[1, 0], &[3], &[0x0b]), None);
    }
}
