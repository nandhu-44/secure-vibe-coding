# Cross-checking with BaxBench

Static analyzers find patterns; they can't tell whether an app is actually exploitable or still works. [BaxBench](https://baxbench.com) ([code](https://github.com/logic-star-ai/baxbench), [paper](https://arxiv.org/abs/2502.11844)) can: 392 backend tasks (28 scenarios × 14 frameworks), each scored with end-to-end functional tests and expert-written exploits. Its headline metric, "correct and secure", is the one users care about.

BaxBench already compares three prompt types with `--safety_prompt none|generic|specific`. The published finding that a generic security reminder barely helps is the baseline this pack has to beat.

## Plan
1. Set up BaxBench as its README describes (Python 3.12, Docker, `pipenv install`, provider API key in the environment).
2. Baseline: generate and test with no safety prompt.
   ```bash
   pipenv run python src/main.py --models <model> --mode generate --n_samples 5 --safety_prompt none
   pipenv run python src/main.py --models <model> --mode test --n_samples 5 --safety_prompt none
   pipenv run python src/main.py --models <model> --mode evaluate --n_samples 5 --safety_prompt none
   ```
3. Pack: produce solutions with `dist/AGENTS.compact.md` (or the full `dist/AGENTS.md`) as the system prompt, and place them where BaxBench tests externally generated code: `results/<model_name>/<scenario_id>/<env_id>/temp<t>-<spec_type>-<prompt_type>/sample<s>/code`. Then run `--mode test` and `--mode evaluate` on them. The adapter that builds prompts from the [BaxBench dataset](https://huggingface.co/datasets/LogicStar/BaxBench) and writes that layout is not written yet; it's the next piece of benchmark work.
4. Report "correct and secure", "correct", and "% insecure of correct" for `none`, `generic` and the pack, on the same model, temperature and sample count.

This measures the rules text only (single-shot generation, no hooks or scanner loop). The agent-loop numbers come from `run_eval.py`.
