"""Chọn nhà cung cấp LLM cho agent: Groq hoặc Cloudflare Workers AI, cùng model gpt-oss-20b.

Chọn bằng dòng LLM_PROVIDER trong file .env (mặc định groq):
    LLM_PROVIDER=groq          cần GROQ_API_KEY
    LLM_PROVIDER=cloudflare    cần CF_ACCOUNT_ID và CF_API_TOKEN, và thư viện openai (pip install openai)

Cả hai đều dùng giao diện chat.completions kiểu OpenAI, nên code agent gọi chung hàm chat().
Lưu ý: so sánh hai cấu hình agent phải chạy trên cùng một nhà cung cấp; kết quả ghi rõ nhà cung cấp
ở trường model (ví dụ "groq/openai/gpt-oss-20b").
"""
import os
import sys

from dotenv import load_dotenv

load_dotenv()

PROVIDER = os.getenv("LLM_PROVIDER", "groq").strip().lower()

if PROVIDER == "groq":
    import groq

    MODEL = "openai/gpt-oss-20b"
    _client = groq.Groq(api_key=os.getenv("GROQ_API_KEY"))
    API_ERRORS = (groq.APIError,)
    RATE_LIMIT_ERRORS = (groq.RateLimitError,)
    _BAD_REQUEST = groq.BadRequestError
elif PROVIDER == "cloudflare":
    import openai

    MODEL = "@cf/openai/gpt-oss-20b"
    account_id, token = os.getenv("CF_ACCOUNT_ID"), os.getenv("CF_API_TOKEN")
    if not account_id or not token:
        raise SystemExit("LLM_PROVIDER=cloudflare cần CF_ACCOUNT_ID và CF_API_TOKEN trong .env")
    _client = openai.OpenAI(
        api_key=token,
        base_url=f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1",
    )
    API_ERRORS = (openai.APIError,)
    RATE_LIMIT_ERRORS = (openai.RateLimitError,)
    _BAD_REQUEST = openai.BadRequestError
else:
    raise SystemExit(f"LLM_PROVIDER không hợp lệ: {PROVIDER!r} (chọn groq hoặc cloudflare)")

MODEL_LABEL = f"{PROVIDER}/{MODEL.removeprefix('@cf/')}"

# Một số tham số Groq nhận nhưng nhà cung cấp khác có thể không nhận. Nếu bị từ chối (400),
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
    except _BAD_REQUEST as e:
        if _compat:
            raise
        _compat = True
        print(f"[llm_provider] {PROVIDER} từ chối tham số tùy chọn ({e}); "
              "gọi lại không có reasoning_effort/response_format.", file=sys.stderr)
        resp = _client.chat.completions.create(**_strip_optional(kwargs))
    return resp.choices[0].message
