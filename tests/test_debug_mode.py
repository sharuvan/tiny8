"""Unit tests for debug-mode arithmetic violation recording."""

from tiny8 import CPU, assemble
from tiny8.cpu import SREG_C


def _run_debug_program(
    src: str,
    *,
    setup=None,
    max_steps: int = 20,
    debug_mode: bool = True,
) -> CPU:
    cpu = CPU(debug_mode=debug_mode)
    cpu.load_program(assemble(src))
    if setup is not None:
        setup(cpu)
    cpu.run(max_steps=max_steps, show_progress=False)
    return cpu


def _assert_single_violation(cpu: CPU, *, op: str, kind: str, result: int, masked: int):
    assert len(cpu.math_violations) == 1
    violation = cpu.math_violations[0]
    assert violation["op"] == op
    assert violation["kind"] == kind
    assert violation["result"] == result
    assert violation["masked"] == masked
    assert violation["fuzz_value"] is None


class TestDebugModeArithmeticViolations:
    """Test instruction-level debug-mode violation hooks."""

    def test_add_overflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 0xFF
            ldi r17, 0x01
            add r16, r17
        """)
        _assert_single_violation(cpu, op="add", kind="overflow", result=256, masked=0)

    def test_adc_overflow_records_violation(self):
        cpu = _run_debug_program(
            """
            ldi r16, 0xFF
            ldi r17, 0x00
            adc r16, r17
            """,
            setup=lambda cpu: cpu.set_flag(SREG_C, True),
        )
        _assert_single_violation(cpu, op="adc", kind="overflow", result=256, masked=0)
        assert cpu.math_violations[0]["operands"]["carry_in"] == 1

    def test_sub_underflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 0x00
            ldi r17, 0x01
            sub r16, r17
        """)
        _assert_single_violation(cpu, op="sub", kind="underflow", result=-1, masked=0xFF)

    def test_subi_underflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 0x05
            subi r16, 0x06
        """)
        _assert_single_violation(cpu, op="subi", kind="underflow", result=-1, masked=0xFF)

    def test_sbc_underflow_records_violation(self):
        cpu = _run_debug_program(
            """
            ldi r16, 0x00
            ldi r17, 0x00
            sbc r16, r17
            """,
            setup=lambda cpu: cpu.set_flag(SREG_C, True),
        )
        _assert_single_violation(cpu, op="sbc", kind="underflow", result=-1, masked=0xFF)
        assert cpu.math_violations[0]["operands"]["borrow_in"] == 1

    def test_sbci_underflow_records_violation(self):
        cpu = _run_debug_program(
            """
            ldi r16, 0x00
            sbci r16, 0x00
            """,
            setup=lambda cpu: cpu.set_flag(SREG_C, True),
        )
        _assert_single_violation(cpu, op="sbci", kind="underflow", result=-1, masked=0xFF)
        assert cpu.math_violations[0]["operands"]["borrow_in"] == 1

    def test_inc_overflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 0xFF
            inc r16
        """)
        _assert_single_violation(cpu, op="inc", kind="overflow", result=256, masked=0)

    def test_dec_underflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 0x00
            dec r16
        """)
        _assert_single_violation(cpu, op="dec", kind="underflow", result=-1, masked=0xFF)

    def test_mul_truncation_records_violation_when_high_byte_has_no_destination(self):
        cpu = _run_debug_program("""
            ldi r31, 0x80
            ldi r30, 0x02
            mul r31, r30
        """)
        _assert_single_violation(cpu, op="mul", kind="overflow", result=256, masked=0)
        assert cpu.math_violations[0]["operands"]["high"] == 1

    def test_divide_by_zero_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 42
            ldi r17, 0
            div r16, r17
        """)
        _assert_single_violation(cpu, op="div", kind="divide_by_zero", result=0, masked=0)
        assert cpu.math_violations[0]["operands"]["dividend"] == 42
        assert cpu.math_violations[0]["operands"]["divisor"] == 0

    def test_lsl_bit_loss_records_violation(self):
        cpu = _run_debug_program(
            """
            ldi r16, 0x80
            lsl r16
            """,
            setup=lambda cpu: cpu.set_flag(SREG_C, True),
        )
        _assert_single_violation(cpu, op="lsl", kind="bit_loss", result=256, masked=0)

    def test_lsr_bit_loss_records_violation(self):
        cpu = _run_debug_program(
            """
            ldi r16, 0x01
            lsr r16
            """,
            setup=lambda cpu: cpu.set_flag(SREG_C, True),
        )
        _assert_single_violation(cpu, op="lsr", kind="bit_loss", result=0, masked=0)

    def test_neg_underflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 0x81
            neg r16
        """)
        _assert_single_violation(cpu, op="neg", kind="underflow", result=-129, masked=0x7F)

    def test_sbiw_underflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r24, 0x00
            ldi r25, 0x00
            sbiw r24, 1
        """)
        _assert_single_violation(cpu, op="sbiw", kind="underflow", result=-1, masked=0xFFFF)

    def test_adiw_overflow_records_violation(self):
        cpu = _run_debug_program("""
            ldi r24, 0xFF
            ldi r25, 0xFF
            adiw r24, 1
        """)
        _assert_single_violation(cpu, op="adiw", kind="overflow", result=0x10000, masked=0)

    def test_non_zero_division_does_not_record_violation(self):
        cpu = _run_debug_program("""
            ldi r16, 42
            ldi r17, 7
            div r16, r17
        """)
        assert cpu.math_violations == []

    def test_debug_mode_off_does_not_record_violations(self):
        cpu = _run_debug_program(
            """
            ldi r16, 0xFF
            inc r16
            """,
            debug_mode=False,
        )
        assert cpu.math_violations == []
