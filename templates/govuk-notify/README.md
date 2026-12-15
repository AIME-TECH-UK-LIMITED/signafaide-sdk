# GOV.UK Notify rule templates

Two rules for an agent that sends email, text messages or letters through GOV.UK Notify with `wrap_notify` (Python, `signafaide.govuk_notify`) or `wrapNotify` (TypeScript, `signafaide`). The wrapper records each send under a fixed tool name, the same in both SDKs: `notify_send_email`, `notify_send_sms`, `notify_send_letter` and `notify_send_precompiled_letter`.

| file | rule | where it runs |
|---|---|---|
| [`signafaide.checks.json`](signafaide.checks.json) | Block a send whose recipient is not in the user's instruction (`recipient_origin` is `"not_in_instruction"`) | on this machine, no account needed; copy it to the project root, or merge its `tools` and `rules` into the checks file you have |
| [`rules.json`](rules.json) | Hold more than 50 sends of one kind by one agent in an hour for a person's approval | at the witness, which counts calls; publish it with `signafaide rules publish templates/govuk-notify/rules.json` |

The checks file blocks in enforce mode on the three sends whose recipient the wrapper can read. A precompiled letter carries its address inside the PDF, so its origin is always `"unknown"` and the rule does not apply to it. A send made with no `instruction` given is `"unknown"` too and is not blocked; to block those as well, change the condition to `{"field": "/recipient_origin", "op": "ne", "value": "instruction"}`.

`rules.json` is a whole rule set draft: `signafaide rules publish` shows the change and asks before it publishes, and the published version replaces the rules the project had. On a project that already has rules, add the rule in the console instead (Rules, Add rule: action Hold, the four tools, a limit of 50 calls in 1 hour by the same agent to the same tool). The rule starts Calibrating: it holds nothing until a person turns it On, and until then the console lists the calls it would have held. Change `50` and `3600` to the volume your service sends in normal use.

Notify sends one message per call, so a bulk send is many calls: the limit counts them. Each held call waits up to 15 minutes for a person to approve or reject it in the console (`hold_timeout_ms` in the checks file sets a shorter wait).

These rules support evidence for how an agent's messages were checked. Setup and the recorded fields: [GOV.UK Notify](../../docs/frameworks/govuk-notify.md).
