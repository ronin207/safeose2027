"""NLIP's sample agents' interface to a local model: the GenAI and OllamaClient
classes of nlip_soln/genai.py.

Source: https://github.com/nlip-project/nlip_soln, commit 170ec1a, file
nlip_soln/genai.py. Copyright the nlip_soln authors. Licensed under the Apache
License, Version 2.0; a copy is in LICENSE-nlip_soln beside this file.

Changes from the original, made for nlip-trail on 21 November 2026:
- SimpleGenAI and StatefulGenAI are left out; our agents keep no chat history.
- nlip_sdk.errors.UnImplementedError is replaced by NotImplementedError. That
  module belongs to the nlip_sdk the samples use and is absent from UIUC's.
- The request timeout, fixed at 120 seconds in the original, is a constructor argument
  (``OllamaClient.__init__`` and the ``httpx.post`` call in ``_base_httpx_call``).
No other line of the two classes is changed.
"""

from typing import Literal

import httpx


class GenAI:

    def generate(self, prompt: str, **kwargs) -> str:
        raise NotImplementedError("generate")

    def generate_templated(
        self, prompt_template: str, prompt_args: dict, **kwargs
    ) -> str:
        prompt = prompt_template.format(**prompt_args)
        return self.generate(prompt, **kwargs)

    def get_embeddings(self, prompt: str, **kwargs) -> list[float]:
        raise NotImplementedError("get_embeddings")


class OllamaClient(GenAI):
    def __init__(self, host: str = "localhost", port: int = 11434, model="mistral",
                 timeout: float = 120.0):
        self.host = host
        self.port = port
        self.model = model
        self.timeout = timeout

    def __str__(self):
        return f"{self.model} at http://{self.host}:{self.port}/  "

    def _base_httpx_call(
        self,
        apicall: Literal["generate", "embeddings", "chat"],
        priority_data: dict,
        **kwargs,
    ):
        url = f"http://{self.host}:{self.port}/api/{apicall}"
        data = kwargs
        data.update(priority_data)
        resp = httpx.post(url, json=data, timeout=self.timeout)
        return resp.raise_for_status().json()

    def generate(self, prompt: str, **kwargs) -> str:
        data = {"model": self.model, "prompt": prompt, "stream": False}
        results = self._base_httpx_call("generate", data)
        return results["response"]

    def get_embeddings(self, prompt: str, **kwargs) -> list[float]:
        data = {"model": self.model, "prompt": prompt, "stream": False}

        results = self._base_httpx_call("embeddings", data)
        return results["embedding"]

    def chat(self, this_message, history=list(), **kwargs):
        llama_message = history + [this_message]
        data = {"model": self.model, "messages": llama_message, "stream": False}
        results = self._base_httpx_call("chat", data, **kwargs)
        return results.get("message", None)
