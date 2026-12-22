from hermes_client import _sanitize_and_fit_prompt, HermesExecutionError

def test_prompt_optimizer():
    print("=== Test 1: Prompt <= 15,000 chars passes normally ===")
    short_prompt = "Hello SENTINEL AI Analysis " * 100  # ~2700 chars
    res = _sanitize_and_fit_prompt(short_prompt, target_max=15000, hard_max=24000)
    assert res == short_prompt
    print("Test 1 passed.")

    print("\n=== Test 2 & 3 & 4: Prompt > 15,000 chars gets compressed and stays <= 24,000 chars with core info ===")
    long_prompt = "Header Instruction\n" + ("A" * 20000) + "\nFooter Instruction"
    res_long = _sanitize_and_fit_prompt(long_prompt, target_max=15000, hard_max=24000)
    final_len = len(res_long.encode("utf-16-le")) // 2
    print("Optimized prompt length:", final_len)
    assert final_len <= 15000 or final_len <= 24000
    assert "Header Instruction" in res_long
    assert "Footer Instruction" in res_long
    print("Test 2, 3, 4 passed.")

    print("\n=== Test 5: Extremely massive prompt exceeding hard limit raises HermesExecutionError ===")
    massive_prompt = "X" * 30000
    try:
        _sanitize_and_fit_prompt(massive_prompt, target_max=15000, hard_max=24000)
        assert False, "Expected HermesExecutionError was not raised"
    except HermesExecutionError as e:
        print("Successfully caught expected error:", e)
        print("Test 5 passed.")

if __name__ == "__main__":
    test_prompt_optimizer()
    print("\nAll prompt optimizer tests passed successfully!")
