"""HTTP client for a local Ollama server, used to send prompts to the configured model."""

import httpx

from config import MODEL_NAME, OLLAMA_HOST


class OllamaError(Exception):
    """Raised when Ollama is unreachable, times out, returns an error, or replies unexpectedly."""


class LLMClient:
    """Minimal client for the Ollama /api/generate endpoint."""

    def __init__(
        self,
        host: str | None = None,
        model: str | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.host = (host or OLLAMA_HOST).rstrip("/")
        self.model = model or MODEL_NAME
        self.timeout = timeout

    def generate(self, prompt: str) -> str:
        """Send a prompt to Ollama and return the generated text."""
        payload = {"model": self.model, "prompt": prompt, "stream": False}
        try:
            response = httpx.post(
                f"{self.host}/api/generate",
                json=payload,
                timeout=self.timeout,
            )
            response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise OllamaError(
                f"Ollama did not respond within {self.timeout} seconds."
            ) from exc
        except httpx.ConnectError as exc:
            raise OllamaError(
                f"Could not connect to Ollama at {self.host}. Is the server running?"
            ) from exc
        except httpx.HTTPStatusError as exc:
            raise OllamaError(
                f"Ollama returned HTTP {exc.response.status_code}."
            ) from exc
        except httpx.HTTPError as exc:
            raise OllamaError(f"Request to Ollama failed: {exc}") from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise OllamaError("Unexpected response from Ollama: invalid JSON.") from exc

        if not isinstance(data, dict) or "response" not in data:
            raise OllamaError("Unexpected response from Ollama: missing 'response' field.")
        return data["response"]
