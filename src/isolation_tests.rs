//! Exercise the machine directly, independent of packaging or image identity.
use super::*;

fn op(kind: u8, width: u8, d: u16, a: u16, b: u16) -> [u8; 8] {
    let [d0, d1] = d.to_le_bytes();
    let [a0, a1] = a.to_le_bytes();
    let [b0, b1] = b.to_le_bytes();
    [kind, width, d0, d1, a0, a1, b0, b1]
}

fn run(m: &mut [u8], code: &[[u8; 8]], start: usize) -> Option<bool> {
    Machine {
        m,
        code,
        input: &[0xff; 64],
        fuel: 10_000,
        now: Some(0),
    }
    .block(start, 0, 0)
}

#[test]
fn bounds_follow_the_operands() {
    let mut m = vec![0; MEMORY];
    let last = MEMORY as u16 - 8;
    let end = [END; 8];
    m[..8].fill(42);
    assert_eq!(run(&mut m, &[op(COPY, 0, last, 0, 8), end], 0), Some(false));
    assert_eq!(&m[MEMORY - 8..], &[42; 8]);
    for bad in [
        op(COPY, 0, last, 0, 64),
        op(COPY, 0, 0, last, 9),
        op(REV, 0, last, 0, 9),
        op(FILL, 99, last, 0, 9),
        op(READ_INPUT, 0, last, 16, 0),
        op(COPY_VAR, 0, last, 0, 0),
        op(PUT, 16, last, 0, 16),
        op(PUT, 16, 0, last, 16),
        op(PUT, 1, 0, 0, 0),
        op(ADD, 0, last + 5, 0, 0),
        op(MUL_ACC, 1, last, 0, 0),
        op(SUB, 2, 0, last, 0),
        op(CMOV, 2, last, 0, 0),
        op(SHR, 0, 0, 0, 32),
        op(SHL, 0, 0, 0, 33),
        op(0xff, 0, 0, 0, 0),
    ] {
        let before = m.clone();
        assert_eq!(run(&mut m, &[bad, end], 0), None, "opcode {}", bad[0]);
        assert!(m == before);
    }
    let stride = [
        op(COPY, 0, INDEX + last, 0, 8),
        end,
        op(REPEAT, 8, 0, 2, 0),
        end,
    ];
    assert!(run(&mut m, &stride, 2).is_none());
    let stalled = [end, op(SCAN, 0, 0, 16, 24), end];
    put32(&mut m, 24, 64);
    assert!(run(&mut m, &stalled, 1).is_none());
}

#[test]
fn operand_stress_with_guard_regions() {
    let mut storage = vec![0x67; MEMORY + 64];
    let mut state = 0x94b560efu32;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };
    let input = [0x88; 32];
    for i in 0..100_000 {
        let kind = if i < 256 {
            i as u8
        } else {
            ALL_OPS[next() as usize % ALL_OPS.len()]
        };
        let inst = op(
            kind,
            next() as u8,
            next() as u16,
            next() as u16,
            next() as u16,
        );
        let code = [inst, [END; 8]];
        let mut machine = Machine {
            m: &mut storage[32..32 + MEMORY],
            code: &code,
            input: &input,
            fuel: 1000,
            now: Some(next() as u64),
        };
        let _ = machine.block(0, (next() & 0x7fff) as usize, 0);
    }
    assert_eq!(&storage[..32], &[0x67; 32]);
    assert_eq!(&storage[MEMORY + 32..], &[0x67; 32]);
}

fn check_one(
    input: &[u8],
    instruction: [u8; 8],
    registers: &[(usize, u32)],
    expected: Option<(usize, &[u8])>,
) {
    let mut m = vec![0x51; MEMORY];
    for &(pos, value) in registers {
        put32(&mut m, pos, value)
    }
    let mut want = m.clone();
    if let Some((pos, bytes)) = expected {
        want[pos..][..bytes.len()].copy_from_slice(bytes)
    }
    let code = [instruction, [END; 8]];
    let mut machine = Machine {
        m: &mut m,
        code: &code,
        input,
        fuel: 1000,
        now: Some(0),
    };
    assert_eq!(
        machine.block(0, 0, 0),
        expected.map(|_| false),
        "instruction {instruction:?}, registers {registers:?}"
    );
    assert!(
        m == want,
        "unexpected scratch write for {instruction:?} with {registers:?}"
    );
}

#[test]
fn copy_source_and_destination_edges() {
    let last = MEMORY as u16 - 1;
    for width in [1u16, 2, 4, 8, 16, 63, 64, 255, 256, 4096] {
        let at = MEMORY as u16 - width;
        for (src, dst) in [(at, 32), (32, at)] {
            for kind in [COPY, REV, COPY_VAR] {
                for extra in [0u16, 1] {
                    let len = width + extra;
                    let ins = op(kind, 0, dst, src, if kind == COPY_VAR { 0 } else { len });
                    let registers = [(0, len as u32)];
                    let mut m = vec![0; MEMORY];
                    put32(&mut m, 0, registers[0].1);
                    m[src as usize..][..width as usize].fill(0xa6);
                    let mut want = m.clone();
                    if extra == 0 {
                        want[dst as usize..][..width as usize].fill(0xa6)
                    }
                    assert_eq!(
                        run(&mut m, &[ins, [END; 8]], 0),
                        (extra == 0).then_some(false)
                    );
                    assert!(m == want, "source={src} destination={dst} width={len}");
                }
            }
        }
    }
    check_one(&[], op(COPY_VAR, 0, last, 32, 0), &[(0, u32::MAX)], None);
    check_one(&[], op(COPY_VAR, 0, 32, last, last), &[], None);
    check_one(&[], op(FILL, 7, last, 0, 1), &[], Some((MEMORY - 1, &[7])));
    check_one(&[], op(FILL, 7, last, 0, 2), &[], None);
}

#[test]
fn read_input_both_edges_and_overflow() {
    let input = [10, 20, 30, 40];
    let last = MEMORY as u16 - 1;
    for (pos, len, dst, result) in [
        (3, 1, last, Some(&input[3..])),
        (0, 4, last - 3, Some(&input[..])),
        (4, 0, last, Some(&input[4..])),
        (4, 1, last, None),
        (5, 0, last, None),
        (0, 5, 12, None),
        (1, 4, 12, None),
        (2, 2, last, None),
        (u32::MAX, 2, 12, None),
        (1, u32::MAX, 12, None),
        (u32::MAX, u32::MAX, 12, None),
    ] {
        check_one(
            &input,
            op(READ_INPUT, 0, dst, 0, 4),
            &[(0, pos), (4, len)],
            result.map(|bytes| (dst as usize, bytes)),
        );
    }
    for (pos_reg, len_reg) in [(last, 4), (0, last)] {
        check_one(
            &input,
            op(READ_INPUT, 0, 32, pos_reg, len_reg),
            &[(0, 1), (4, 1)],
            None,
        );
    }
}

#[test]
fn put_checks_offset_before_addition() {
    let ins = op(PUT, 1, 16, 32, 0);
    check_one(
        &[],
        ins,
        &[(0, MEMORY as u32 - 17), (32, 7)],
        Some((MEMORY - 1, &[7])),
    );
    for offset in [MEMORY as u32 - 16, u32::MAX - 16, u32::MAX] {
        check_one(&[], ins, &[(0, offset), (32, 7)], None);
    }
}

#[test]
fn variable_repeat_limit_precedes_iteration() {
    let code = [
        op(SET, 0, 8, 1, 0),
        [END; 8],
        op(REPEAT_VAR, 1, 0, 0, 2),
        [END; 8],
    ];
    let mut m = vec![0; MEMORY];
    put32(&mut m, 0, 3);
    assert_eq!(run(&mut m, &code, 2), None);
    assert_eq!(get32(&m, 8), 0);
    put32(&mut m, 0, 2);
    assert_eq!(run(&mut m, &code, 2), Some(false));
    assert_eq!(get32(&m, 8), 1);
}

#[test]
fn wide_lane_ops_and_clock() {
    let mut m = vec![0u8; MEMORY];
    put64(&mut m, 0, 0x0123_4567_89ab_cdef);
    put64(&mut m, 8, 0xfedc_ba98_7654_3210);
    let end = [END; 8];
    // ADD64 (wrapping), AND64, ROR64 (b field is the immediate rotate), SHR64.
    assert_eq!(run(&mut m, &[op(ADD64, 0, 16, 0, 8), end], 0), Some(false));
    assert_eq!(
        get64(&m, 16),
        0x0123_4567_89ab_cdefu64.wrapping_add(0xfedc_ba98_7654_3210)
    );
    assert_eq!(run(&mut m, &[op(AND64, 0, 16, 0, 8), end], 0), Some(false));
    assert_eq!(get64(&m, 16), 0x0123_4567_89ab_cdef & 0xfedc_ba98_7654_3210);
    assert_eq!(run(&mut m, &[op(ROR64, 0, 16, 0, 28), end], 0), Some(false));
    assert_eq!(get64(&m, 16), 0x0123_4567_89ab_cdefu64.rotate_right(28));
    assert_eq!(run(&mut m, &[op(SHR64, 0, 16, 0, 6), end], 0), Some(false));
    assert_eq!(get64(&m, 16), 0x0123_4567_89ab_cdef >> 6);
    // SHR64 by >= 64 fails closed, like SHR.
    assert_eq!(run(&mut m, &[op(SHR64, 0, 16, 0, 64), end], 0), None);

    // GETTIME writes the injected host clock as 8 LE bytes.
    let mut mm = vec![0u8; MEMORY];
    let code = [op(GETTIME, 0, 24, 0, 0), [END; 8]];
    let mut machine = Machine {
        m: &mut mm,
        code: &code,
        input: &[],
        fuel: 10,
        now: Some(0x00000000_DEADBEEF),
    };
    assert_eq!(machine.block(0, 0, 0), Some(false));
    assert_eq!(get64(&mm, 24), 0x00000000_DEADBEEF);

    // Bounds: a wide write at the very end is rejected without touching memory.
    let last = MEMORY as u16 - 1;
    check_one(&[], op(ADD64, 0, last, 0, 0), &[], None);
    check_one(&[], op(GETTIME, 0, last, 0, 0), &[], None);
}

#[test]
fn indirect_spans_include_the_last_byte() {
    for width in 1..=255u8 {
        for kind in [GATHER, PUT] {
            let at = MEMORY - width as usize;
            let ins = if kind == GATHER {
                op(kind, width, 512, 100, 0)
            } else {
                op(kind, width, 100, 512, 0)
            };
            let off = (at - 100) as u32;
            let bytes = vec![0x51; width as usize];
            check_one(
                &[],
                ins,
                &[(0, off)],
                Some((if kind == GATHER { 512 } else { at }, &bytes)),
            );
            for bad in [off + 1, u32::MAX] {
                check_one(&[], ins, &[(0, bad)], None);
            }
            check_one(&[], op(kind, width, 0, 0, 32765), &[], None);
        }
    }
}

#[test]
fn wide_spans_and_fuel_are_checked_before_writes() {
    for n in 16..=128u8 {
        let c = (MEMORY - 12 - n as usize * 8) as u16;
        for instr in [
            op(MIX64, n, 32705, 256, 512),
            op(MIX64, n, 0, 32641, 512),
            op(MIX64, n, 0, 256, c + 1),
        ] {
            check_one(&[], instr, &[], None);
        }
        let mut m = vec![0x58; MEMORY];
        let before = m.clone();
        let code = [op(MIX64, n, 0, 256, c), [END; 8]];
        let mut machine = Machine {
            m: &mut m,
            code: &code,
            input: &[],
            fuel: 4 * n as u32,
            now: Some(0),
        };
        assert_eq!(machine.block(0, 0, 0), None);
        assert!(m == before);
        assert_eq!(run(&mut m, &code, 0), Some(false));
        assert!(m[64..] == before[64..]);
    }
    for n in [0, 15, 129, 255] {
        check_one(&[], op(MIX64, n, 0, 64, 256), &[], None);
    }
}

#[test]
fn wide_operands_need_all_eight_bytes() {
    for k in [ADD64, AND64, SHR64, ROR64, GETTIME, MUL64, SUB64] {
        check_one(&[], op(k, 0, 32761, 0, 0), &[], None);
        if k != GETTIME {
            check_one(&[], op(k, 0, 16, 32761, 0), &[], None);
        }
        if matches!(k, ADD64 | AND64 | MUL64 | SUB64) {
            check_one(&[], op(k, 0, 16, 0, 32761), &[], None);
        }
    }
}

#[test]
fn local_reads_obey_cursor_limit_and_register_bounds() {
    let ins = op(READ_LOCAL, 0, 16, 0, 4);
    for (pos, limit) in [
        (31, 31),
        (32, 31),
        (0, 32769),
        (u32::MAX, 32),
        (0, u32::MAX),
    ] {
        check_one(&[], ins, &[(0, pos), (4, limit)], None);
    }
    for instr in [
        op(READ_LOCAL, 0, 32761, 0, 4),
        op(READ_LOCAL, 0, 0, 32765, 4),
        op(READ_LOCAL, 0, 0, 4, 32765),
    ] {
        check_one(&[], instr, &[], None);
    }
    let mut m = vec![0; MEMORY];
    put32(&mut m, 0, 32767);
    put32(&mut m, 4, 32768);
    m[32767] = 42;
    assert_eq!(run(&mut m, &[ins, [END; 8]], 0), Some(false));
    assert_eq!(get64(&m, 16), 42);
    assert_eq!(get32(&m, 0), 32768);
}

#[test]
fn insufficient_fuel_aborts_before_bulk_write() {
    let mut m = vec![0; MEMORY];
    let code = [op(FILL, 42, 10, 0, 8192), [END; 8]];
    let mut machine = Machine {
        m: &mut m,
        code: &code,
        input: &[],
        fuel: 2,
        now: Some(0),
    };
    assert!(machine.block(0, 0, 0).is_none());
    assert!(m.iter().all(|&b| b == 0));
}
