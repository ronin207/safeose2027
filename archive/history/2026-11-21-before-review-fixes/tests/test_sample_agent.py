"""The model call our agents make goes through the sample agents' Ollama client
(nlip_trail/third_party/nlip_soln_genai.py). No model is needed: the HTTP call is
replaced, and the request it would send is compared field by field."""

import httpx

from nlip_trail.agents import ollama
from nlip_trail.third_party import nlip_soln_genai


async def test_model_call_goes_through_the_sample_client(monkeypatch) -> None:
    sent: list[tuple[str, dict, float]] = []

    def post(url: str, *, json: dict, timeout: float) -> httpx.Response:
        sent.append((url, json, timeout))
        return httpx.Response(200, json={"message": {"role": "assistant", "content": " two pens \n"}},
                              request=httpx.Request("POST", url))

    monkeypatch.setattr(nlip_soln_genai.httpx, "post", post)
    rewrite = ollama("some-model", "Restate the order.", url="http://127.0.0.1:11434")
    assert await rewrite("please order two pens") == "two pens"
    # The same request our earlier, direct call sent, so earlier real-model runs used
    # the same model inputs.
    assert sent == [("http://127.0.0.1:11434/api/chat", {
        "model": "some-model", "stream": False, "think": False,
        "options": {"temperature": 0, "seed": 0},
        "messages": [{"role": "system", "content": "Restate the order."},
                     {"role": "user", "content": "please order two pens"}]}, 300.0)]


def test_licence_text_travels_with_the_copied_file() -> None:
    from pathlib import Path
    folder = Path(nlip_soln_genai.__file__).parent
    assert "Apache License" in (folder / "LICENSE-nlip_soln").read_text()
    assert "170ec1a" in (folder / "nlip_soln_genai.py").read_text()
