import json
import os
import subprocess
import tempfile
from pathlib import Path


# Hermes configuration
HERMES_EXE = r"C:\Users\user\AppData\Local\hermes\bin\hermes.exe"
HERMES_PROVIDER = os.getenv("HERMES_PROVIDER", "openrouter")
HERMES_MODEL = os.getenv(
    "HERMES_MODEL",
    "openai/gpt-6.2-sol"
)
HERMES_TIMEOUT = 300


class HermesExecutionError(Exception):
    """Hermes execution error."""
    pass


def _prompt_length(prompt: str) -> int:
    """Windows 명령행 길이 계산에 맞춰 UTF-16 코드 단위 수를 반환합니다."""
    return len(prompt.encode("utf-16-le")) // 2


def _sanitize_and_fit_prompt(
    prompt: str,
    target_max: int = 15000,
    hard_max: int = 24000
) -> str:
    """
    프롬프트의 공백만 안전하게 정리합니다.
    JSON 증거를 임의로 잘라 분석 내용을 훼손하지 않으며,
    안전 한도를 넘으면 호출 전에 명확한 오류를 발생시킵니다.
    """
    if not isinstance(prompt, str):
        raise ValueError("Prompt must be a string.")

    original_length = _prompt_length(prompt)
    if original_length <= target_max:
        return prompt

    print(
        f"[Prompt Optimizer] Prompt length={original_length}, "
        f"target={target_max}. Trying whitespace normalization."
    )

    compressed = " ".join(prompt.split())
    compressed_length = _prompt_length(compressed)

    if compressed_length < original_length:
        print(
            f"[Prompt Optimizer] Whitespace normalization: "
            f"{original_length} -> {compressed_length}"
        )
    else:
        print("[Prompt Optimizer] Whitespace normalization made no reduction.")

    if compressed_length > hard_max:
        raise HermesExecutionError(
            "Prompt exceeds safe command-line limit; split the finding batch. "
            f"PromptLength={compressed_length}, HardMax={hard_max}"
        )

    if compressed_length > target_max:
        print(
            f"[Prompt Optimizer] Prompt remains above target "
            f"({compressed_length}>{target_max}) but is below hard limit; "
            "preserving full prompt without destructive truncation."
        )

    return compressed


def run_hermes(prompt: str) -> dict:
    """
    Execute Hermes Agent and return its response and usage information.
    """

    prompt = _sanitize_and_fit_prompt(
        prompt,
        target_max=15000,
        hard_max=24000
    )

    with tempfile.TemporaryDirectory(prefix="sentinel_hermes_") as temp_dir:
        usage_path = Path(temp_dir) / "usage.json"

        command = [
            HERMES_EXE,
            "--safe-mode",
            "--provider", HERMES_PROVIDER,
            "--model", HERMES_MODEL,
            "--oneshot", prompt,
            "--usage-file", str(usage_path)
        ]

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=HERMES_TIMEOUT,
                check=False
            )

        except FileNotFoundError as exc:
            raise HermesExecutionError(
                f"Hermes process creation failed. "
                f"WinError={exc.winerror}, "
                f"Filename={exc.filename}, "
                f"PromptLength={len(prompt)}, "
                f"ExecutableExists={Path(HERMES_EXE).is_file()}, "
                f"WorkingDirectory={os.getcwd()}"
            ) from exc

        except subprocess.TimeoutExpired as exc:
            stdout_text = exc.stdout or ""
            stderr_text = exc.stderr or ""
            if isinstance(stdout_text, bytes):
                stdout_text = stdout_text.decode("utf-8", errors="replace")
            if isinstance(stderr_text, bytes):
                stderr_text = stderr_text.decode("utf-8", errors="replace")
            raise HermesExecutionError(
                "Hermes execution timed out. "
                f"Timeout={HERMES_TIMEOUT}s, "
                f"PromptLength={_prompt_length(prompt)}, "
                f"STDERR={(stderr_text.strip() or '<empty>')[:2000]!r}, "
                f"STDOUT={(stdout_text.strip() or '<empty>')[:1000]!r}"
            ) from exc

        usage = {}

        if usage_path.exists():
            try:
                usage = json.loads(
                    usage_path.read_text(encoding="utf-8")
                )
            except (json.JSONDecodeError, OSError):
                usage = {}

        if result.returncode != 0:
            stderr_text = (result.stderr or "").strip()
            stdout_text = (result.stdout or "").strip()
            print(
                "[Hermes Process Error] "
                f"returncode={result.returncode}, "
                f"prompt_length={_prompt_length(prompt)}, "
                f"command_arg_length={sum(len(str(arg)) for arg in command)}, "
                f"stderr_length={len(stderr_text)}, "
                f"stdout_length={len(stdout_text)}"
            )
            raise HermesExecutionError(
                f"Hermes exited with code {result.returncode}. "
                f"STDERR={(stderr_text or '<empty>')[:4000]!r}. "
                f"STDOUT={(stdout_text or '<empty>')[:2000]!r}. "
                f"PromptLength={_prompt_length(prompt)}"
            )

        response = result.stdout.strip()

        if not response:
            raise HermesExecutionError(
                "Hermes returned an empty response."
            )

        return {
            "response": response,
            "usage": usage,
            "provider": HERMES_PROVIDER,
            "model": HERMES_MODEL
        }
