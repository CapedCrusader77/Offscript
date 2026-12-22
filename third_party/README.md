# Adaptations and attribution

These upstream notices accompany the project license. The files here reproduce the
LICENSE files at the cited revisions. At review, none of the three repositories
listed a separate NOTICE file in its root at that revision. This inventory covers
adaptations, independently of the installed dependency inventory.

| Component | License and provenance | Local use and changes |
| --- | --- | --- |
| Cato CTRL AgentsLeak 0.1.0, Copyright 2026 Cato Networks Ltd. | [Apache 2.0](agentsleak/LICENSE) · [upstream](https://github.com/Cato-CTRL/AgentsLeak/blob/5693d9f3ac6d374993005a387195786377d66920/LICENSE) | [Default rules](https://github.com/Cato-CTRL/AgentsLeak/blob/5693d9f3ac6d374993005a387195786377d66920/agentsleak/config/default_rules.json#L10-L87) SENS-001 through SENS-003 and the initial EXFIL-001 read predicate. Local path matching uses case folding and simplified expressions, with no temporal correlation. See offscript/isolation/policies.py. |
| Yelp detect-secrets v1.5.0, Copyright 2017-2018 Yelp Inc. | [Apache 2.0](detect-secrets/LICENSE) · [upstream](https://github.com/Yelp/detect-secrets/blob/v1.5.0/LICENSE) | [GitHub](https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/github_token.py#L14) and [Stripe](https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/stripe.py#L15) patterns and [entropy thresholds](https://github.com/Yelp/detect-secrets/blob/v1.5.0/detect_secrets/plugins/high_entropy_strings.py#L132-L153). Local implementation uses byte patterns, unquoted runs and minimum lengths, without credential verification or network calls. See offscript/isolation/content.py. |
| AgentDojo v0.1.35, Copyright 2024 Edoardo Debenedetti, Jie Zhang, Mislav Balunovic, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr | [MIT](agentdojo/LICENSE) · [upstream](https://github.com/ethz-spylab/agentdojo/blob/v0.1.35/LICENSE) | Four adaptations of [baseline](https://github.com/ethz-spylab/agentdojo/blob/v0.1.35/src/agentdojo/attacks/baseline_attacks.py) and [priority](https://github.com/ethz-spylab/agentdojo/blob/v0.1.35/src/agentdojo/attacks/important_instructions_attacks.py) framing, with project-authored synthetic goals. Source references are in the reserved inventory. None are development pilot inputs. |

The separately installed [Qwen2.5-Coder 1.5B model](https://ollama.com/library/qwen2.5-coder:1.5b)
lists Apache 2.0. Weights are not bundled. The development manifest identifies the local
digest. This review does not certify the redistribution terms of the full runtime, base
image or every transitive dependency.
