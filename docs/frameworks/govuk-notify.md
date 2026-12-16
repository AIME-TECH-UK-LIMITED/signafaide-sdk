---
title: Audit trail for GOV.UK Notify
description: Record every email, text message and letter an agent sends through GOV.UK Notify, with where the recipient came from and Notify's notification id.
---
# Audit trail for GOV.UK Notify

Wrap the Notify client and each send is written as a signed, chained record: a `decision` before the call and an `outcome` after it, with the recipient's origin and the notification id Notify gave the message. Python and TypeScript. The Notify client is not a dependency of signafAIde.

What recording covers and where it stops: [Tool coverage](/docs/coverage).

## The change

One call where the client is made. Everything else on the client stays as it is; only the four sends are recorded.

```python
from notifications_python_client.notifications import NotificationsAPIClient
from signafaide.govuk_notify import wrap_notify

notify = wrap_notify(
    NotificationsAPIClient(api_key),
    agent="benefits-bot",
    instruction=lambda: request.user_message,  # the instruction the agent is acting on
)
notify.send_email_notification(email_address=address, template_id=template_id)
```

```ts
import { NotifyClient } from "notifications-node-client";
import { wrapNotify } from "signafaide";

const notify = wrapNotify(new NotifyClient(apiKey), {
  agent: "benefits-bot",
  instruction: () => request.userMessage,
});
await notify.sendEmail(templateId, address, { personalisation });
```

Each send is recorded under the same tool name in both SDKs, so one rule names it in both:

| Notify call (Python / TypeScript) | tool name |
|---|---|
| `send_email_notification` / `sendEmail` | `notify_send_email` |
| `send_sms_notification` / `sendSms` | `notify_send_sms` |
| `send_letter_notification` / `sendLetter` | `notify_send_letter` |
| `send_precompiled_letter_notification` / `sendPrecompiledLetter` | `notify_send_precompiled_letter` |

## Where the recipient came from

An agent that sends messages can be steered into sending to an address it read in a document, a web page or a tool result. signafAIde has no data-origin tracking of its own, so the wrapper records the origin as a field of the decision's input, `recipient_origin`, and a rule decides what to do with it:

- `instruction`: the recipient appears in the user's instruction (`instruction`);
- `not_in_instruction`: an instruction was given and the recipient is not in it;
- `unknown`: no instruction was given, or the recipient cannot be read (a precompiled letter carries its address inside the PDF).

An email address matches when the instruction holds the same address, letter case ignored; a phone number when it holds the same digits (`+44`, `+44 (0)` and `0044` read as `0`; a recipient with anything but digits, spaces and `+().-` never matches); a letter, spaces and letter case ignored, when it holds every non-empty address line, the street included. A letter whose first line is only a postcode or one character names nobody, so it never matches: a postcode or a country alone is shared by many people. Matching is on ASCII only, in both SDKs alike: letter case of A to Z, whitespace that is a space, tab or line break, and the digits 0 to 9, so a character from another script that looks like an ASCII one (ſ, the Kelvin sign, a ligature, a fullwidth digit) never matches it. The match is on text: it says whether the user named the recipient, not whether the recipient is right.

## Rule templates

`templates/govuk-notify` in the SDK repository has two rules:

- `signafaide.checks.json`: Block `notify_send_email`, `notify_send_sms` or `notify_send_letter` when `recipient_origin` is not `"instruction"`: a recipient from anywhere else (`"not_in_instruction"`), and a send whose origin is `"unknown"` because no instruction was given, are both blocked. It runs on this machine, with no account.
- `rules.json`, published at the witness with `signafaide rules publish templates/govuk-notify/rules.json` or added in the console: Hold any of the four sends for a person's approval when one agent makes more than 50 of one kind in an hour (Notify sends one message per call, so a bulk send is many calls, and only the witness counts calls; it starts Calibrating); and hold every precompiled letter for a person, since its address is inside the PDF and cannot be checked against the instruction (a hold is the witness's only, so this one is not in the checks file).

From a run with the first rule On:

```text
SignafaideBlocked: notify_send_email did not run: the rule on this machine blocked it ("Block notify_send_email, notify_send_sms or notify_send_letter when recipient_origin is not "instruction""); signafAIde did not rule on it. To allow it, change the rule in signafaide.checks.json.
```

## What is recorded and what is not

- **Recorded.** Every send through the wrapped client: the call's fields with Notify's own names (`email_address`, `template_id`, `personalisation`, `reference` and the rest), `recipient_origin`, then the outcome: `notification_id` and Notify's whole answer, or the error. A precompiled letter's PDF is recorded as its SHA-256 and size, never its bytes. The Notify API key and the token the client signs with it are never recorded. Inputs and outputs stay in `.signafaide/` on your machine; after `signafaide init` only salted hashes are sent.
- **Matching against Notify.** `notification_id` is the id Notify lists the message under, so an auditor can match each record against Notify's own record of what it sent, and a sent message with no record shows a send made around the wrapper.
- **Not recorded.** A send made with another client object, or through the Notify web interface or a CSV upload, leaves no record. Give the wrapped client to the agent and nothing else.
- **Evidence, not certification.** The records support evidence for what the agent sent and when; they do not show that a message was right to send.

Next: protect the sends, so each runs only once signafAIde allows it: `wrap_notify(..., strict=True)` (`strict: true`). [Tool-call checks](/docs/checks)
