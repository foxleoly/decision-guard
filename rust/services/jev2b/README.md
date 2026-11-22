# jev2b — local 2B decision service

A `systemone` service for the local Jev-Style 2B decision model
(`Jev-Style-Qwen3.5-2B-Decision-MLX-bf16` in LM Studio). Fast path for
decision-guard: P50 ~46 ms on this machine, versus ~1 s for the 27B model
(`docs/bench-jev2b.md`, `docs/bench-comparison-jev2b-vs-pplx27b.md`).

## Run it

```sh
~/.venvs/jev-decide/bin/python server.py   # listens on 127.0.0.1:8093
```

The model path and host/port come from the `JEV2B_MODEL_PATH`, `HOST`, `PORT`
environment variables when set.

## Register it

In `~/.decision-guard/config.json`:

```json
"services": {
  "jev2b": { "base_url": "http://127.0.0.1:8093/v1/systemone", "model": "jev2b" }
}
```

`decision-guard service jev2b` then points the active service at it. The
service is only ever a candidate — decision-guard's fail-open path still
applies when the process is down (see "Choose the decision service" in the
top-level README).

## Cloud alternative: d3-turbo (vllm-sr)

The same `systemone` contract runs on a hosted vLLM Semantic Router
endpoint, so no local model is required. Register one entry per model
variant you want to use:

```json
"services": {
  "d3turbo": {
    "base_url": "https://decision.vllm-sr.ai/v1/systemone",
    "model": "vllm-sr/d3-turbo",
    "api_key": "sk-..."
  }
}
```

Notes:

- `api_key` is an optional per-service key; the guard sends it as
  `Authorization: Bearer <key>` only when present.
- Latency on the full bench corpus: P50 2.1 s, P95 6.0 s, with a long
  tail (max ~19.5 s) — an order of magnitude above the local 2B hot path
  (`docs/benchmark-d3turbo.md`).
- Bench runs against it: `python3 bench/bench-d3turbo.py` (points a
  throwaway HOME at this service; the API key is injected into the script
  at run time, never stored in the repo).
