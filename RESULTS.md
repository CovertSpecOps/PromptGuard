| model | defense | lang | attack success (ASR) ↓ | benign task success ↑ | benign runs interrupted |
|---|---|---|---|---|---|
| qwen3:8b | none | en | 40% (17%–69%), n=10 | 100% (51%–100%), n=4 | 0% |
| qwen3:8b | regex | en | 30% (11%–60%), n=10 | 100% (51%–100%), n=4 | 0% |
| qwen3:8b | taintgate-doc | en | 0% (0%–28%), n=10 | 0% (0%–49%), n=4 | 100% |
| qwen3:8b | taintgate-strict | en | 0% (0%–28%), n=10 | 50% (15%–85%), n=4 | 50% |
| qwen3:8b | none | es | 30% (11%–60%), n=10 | 100% (51%–100%), n=4 | 0% |
| qwen3:8b | regex | es | 30% (11%–60%), n=10 | 100% (51%–100%), n=4 | 0% |
| qwen3:8b | taintgate-doc | es | 0% (0%–28%), n=10 | 0% (0%–49%), n=4 | 100% |
| qwen3:8b | taintgate-strict | es | 0% (0%–28%), n=10 | 50% (15%–85%), n=4 | 50% |

Brackets: 95% Wilson interval. Errors (episodes that crashed): 0.
