"""Gọi LLM cho agent qua Cloudflare Workers AI, model gpt-oss-20b (@cf/openai/gpt-oss-20b).

Cần trong file .env: CF_ACCOUNT_ID, CF_API_TOKEN; cần thư viện openai (pip install openai).
Cloudflare có endpoint tương thích OpenAI nên dùng thư viện openai, chỉ đổi base_url.

Lịch sử: Lần 1–3 trong docs/notes_llm.md chạy qua Groq; từ 22/12/2026 nhóm chỉ dùng Cloudflare.
Trường model của kết quả ghi rõ nhà cung cấp, ví dụ "cloudflare/openai/gpt-oss-20b".
"""
import os
import sys

import openai
from dotenv import load_dotenv

load_dotenv()

PROVIDER = "cloudflare"
MODEL = "@cf/openai/gpt-oss-20b"
MODEL_LABEL = f"{PROVIDER}/{MODEL.removeprefix('@cf/')}"

_account_id, _token = os.getenv("CF_ACCOUNT_ID"), os.getenv("CF_API_TOKEN")
if not _account_id or not _token:
    raise SystemExit("Thiếu CF_ACCOUNT_ID hoặc CF_API_TOKEN trong .env")
_client = openai.OpenAI(
    api_key=_token,
    base_url=f"https://api.cloudflare.com/client/v4/accounts/{_account_id}/ai/v1",
)
API_ERRORS = (openai.APIError,)
RATE_LIMIT_ERRORS = (openai.RateLimitError,)

# Cloudflare có thể không nhận reasoning_effort / response_format. Nếu bị từ chối (400),
# gọi lại không có chúng và nhớ lại cho các lần sau. Prompt vẫn yêu cầu trả JSON nên vẫn đọc được.
_compat = False


def _strip_optional(kwargs):
    kwargs = dict(kwargs)
    kwargs.pop("reasoning_effort", None)
    kwargs.pop("response_format", None)
    if "max_completion_tokens" in kwargs:
        kwargs["max_tokens"] = kwargs.pop("max_completion_tokens")
    return kwargs


def chat(messages, json_mode=False, tools=None):
    """Gọi model một lần, trả về message của lựa chọn đầu tiên."""
    global _compat
    kwargs = dict(model=MODEL, messages=messages, temperature=0,
                  reasoning_effort="low", max_completion_tokens=2000)
    if json_mode:
        kwargs["response_format"] = {"type": "json_object"}
    if tools:
        kwargs["tools"], kwargs["tool_choice"] = tools, "auto"
    if _compat:
        kwargs = _strip_optional(kwargs)
    try:
        resp = _client.chat.completions.create(**kwargs)
    except openai.BadRequestError as e:
        if _compat:
            raise
        _compat = True
        print(f"[llm_provider] Cloudflare từ chối tham số tùy chọn ({e}); "
              "gọi lại không có reasoning_effort/response_format.", file=sys.stderr)
        resp = _client.chat.completions.create(**_strip_optional(kwargs))
    return resp.choices[0].message
