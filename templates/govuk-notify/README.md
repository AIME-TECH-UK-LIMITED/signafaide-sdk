# GOV.UK Notify rule templates

Two rules for an agent that sends email, text messages or letters through GOV.UK Notify with `wrap_notify` (Python, `signafaide.govuk_notify`) or `wrapNotify` (TypeScript, `signafaide`). The wrapper records each send under a fixed tool name, the same in both SDKs: `notify_send_email`, `notify_send_sms`, `notify_send_letter` and `notify_send_precompiled_letter`.

| file | rule | where it runs |
|---|---|---|
| [`signafaide.checks.json`](signafaide.checks.json) | Block an email, text message or letter whose recipient is not shown to be in the user's instruction (`recipient_origin` is not `"instruction"`: `"not_in_instruction"` or `"unknown"`) | on this machine, no account needed; copy it to the project root, or merge its `tools` and `rules` into the checks file you have |
| [`rules.json`](rules.json) | Hold more than 50 sends of one kind by one agent in an hour, and every precompiled letter, for a person's approval | at the witness, which counts calls and holds; publish it with `signafaide rules publish templates/govuk-notify/rules.json` |

The checks file blocks in enforce mode on the three sends whose recipient the wrapper can read, whenever the recipient is not shown to be in the instruction: one the agent took from elsewhere, and one sent with no `instruction` given (pass `instruction=` to `wrap_notify`, or `instruction` to `wrapNotify`, so your sends can pass). A letter's recipient is in the instruction when it holds every non-empty address line, the street included; a letter whose first line is only a postcode or one character never matches. A precompiled letter carries its address inside the PDF, so its origin is always `"unknown"`: a block here would stop every one, so `rules.json` holds each for a person instead (a hold is the witness's only).

`rules.json` is a whole rule set draft: `signafaide rules publish` shows the change and asks before it publishes, and the published version replaces the rules the project had. On a project that already has rules, add the rules in the console instead (Rules, Add rule: action Hold, the four tools, a limit of 50 calls in 1 hour by the same agent to the same tool; and action Hold, `notify_send_precompiled_letter`, with no condition). The bulk rule starts Calibrating: it holds nothing until a person turns it On, and until then the console lists the calls it would have held. The precompiled letter rule is On. Change `50` and `3600` to the volume your service sends in normal use.

Notify sends one message per call, so a bulk send is many calls: the limit counts them. Each held call waits up to 15 minutes for a person to approve or reject it in the console (`hold_timeout_ms` in the checks file sets a shorter wait).

These rules support evidence for how an agent's messages were checked. Setup and the recorded fields: [GOV.UK Notify](../../docs/frameworks/govuk-notify.md).
