# CyberSwarm

An isolated cyber range where an **LLM attacker** (Kali tools) and an **LLM defender** (firewall, WAF, IDS) play timed matches, learn from them, and are tested on attacks they never saw. The goal: a defender that keeps improving against an attacker that also improves.

![The project loop](docs/images/loop.png)

## How it works

- **Lab.** Three isolated Docker networks joined by one gateway (nftables firewall, Suricata IDS, WAF proxy). Targets: OWASP Juice Shop and a Flask app; the flag sits in PostgreSQL behind them. A simulated customer browses the shop the whole time.
- **Arena.** A match is 18 ticks. Each tick the attacker acts, the sensors report, and the defender reads a digest and acts or waits. The attack starts at a random tick (or never), addresses are random, and the attacker can change its address.
- **Scoring.** From ground truth: detected, contained, shut out, false alarms on the customer, customer availability.
- **Learning.** After each match both agents write lessons into a playbook. After a round, both models (Qwen2.5-14B) are fine-tuned with QLoRA on their good decisions only.
- **Held-out test.** Scripted attacks the defender never trained on: slow port scan, `sqlmap`, directory busting.

![Lab topology](docs/images/topology.png)

## The web console

| Replay of an episode | Defenders compared |
|---|---|
| ![Replay](docs/images/console_replay.png) | ![Evaluation](docs/images/console_evaluation.png) |
| **Experiments** | **Episode details** |
| ![Experiments](docs/images/console_experiments.png) | ![Episode](docs/images/console_episode.png) |

## Results so far (first round)

| Defender | Attacks detected | Attacker shut out | False alarms (distinct) | Customer availability |
|---|---|---|---|---|
| Untrained | 2 / 3 | 0 / 3 | 0 | 100% |
| Playbook | 3 / 3 | 2 / 3 | 6 | 83% |
| Fine-tuned | 2 / 3 | 1 / 3 | 3 | 99% |

The playbook made the defender vigilant but nervous; fine-tuning calmed it down. With three attacks per defender these differences are not statistically reliable, and the LLM attacker never got past reconnaissance. Next steps: give the attacker a memory, run more episodes, and run more rounds of the loop.

## Quick start

See the results without the lab or a GPU (all 20 episodes are in `runs/arena/`):

```powershell
python dashboard/server.py      # then open http://localhost:8000/dashboard/
```

Run new experiments (Docker, plus an Ollama model reached on `localhost:11434`):

```powershell
cd lab; docker compose up -d --build; ./setup.ps1
cd ../orchestrator
python arena_main.py train --run myrun --episodes 5
python arena_main.py eval  --run myrun --attackers scripted --episodes 5
```

More detail on the design: [ARENA.md](ARENA.md).

## Use the fine-tuned models (no retraining)

The trained LoRA adapters are public on Hugging Face: [yAissin/CyberSwarm-adapters](https://huggingface.co/yAissin/CyberSwarm-adapters). `blue` is the defender, `red` the attacker.

On the Linux machine that runs Ollama, once:

```bash
ollama pull qwen2.5:14b
git clone https://github.com/ggml-org/llama.cpp ~/llama.cpp
python3 -m venv ~/ftenv
~/ftenv/bin/pip install -r ~/llama.cpp/requirements/requirements-convert_lora_to_gguf.txt huggingface_hub
```

Then, from the `ml/` folder of this repo, download the adapters and build the two Ollama models:

```bash
~/ftenv/bin/hf download yAissin/CyberSwarm-adapters --local-dir adapters
for side in blue red; do
  mkdir -p out_$side && cp -r adapters/$side out_$side/adapter
  bash merge_serve_adapter.sh out_$side qwen-$side-ft
done
```

The script merges each adapter into the base model, because Ollama does not load LoRA files directly. Then test the fine-tuned defender from `orchestrator/`:

```bash
python arena_main.py eval --run myrun --episodes 5 --untrained --label finetuned --blue-model qwen-blue-ft
```

`--untrained` means an empty playbook, so only the fine-tuning is measured.

## Layout

```
lab/            Docker lab: gateway (firewall, IDS, WAF), targets, Kali box, customer
orchestrator/   arena engine: matches, agents, tools, scoring  (arena_main.py)
ml/             dataset export and QLoRA fine-tuning
dashboard/      web console
runs/arena/     recorded experiments
```

The lab has no internet access, attack targets are limited to `10.10.0.0/16`, and destructive or denial-of-service commands are refused.
