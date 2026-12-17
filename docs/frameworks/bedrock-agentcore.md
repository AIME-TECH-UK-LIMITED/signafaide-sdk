---
title: signafAIde on Amazon Bedrock AgentCore
description: Run a recorded agent on Amazon Bedrock AgentCore: agent keys from Secrets Manager, local state, AgentCore Gateway tools and the hosts to allow.
---
# signafAIde on Amazon Bedrock AgentCore

AgentCore Runtime runs your agent code (Strands, LangChain, OpenAI Agents SDK or your own) in a container per session, and AgentCore Gateway serves tools to it as an MCP server. signafAIde records the tool calls in your code, as it does anywhere else; this page is about what changes on AgentCore.

## Recording the tool calls

- **Strands:** `hooks=[SignafaideHooks(...)]` ([Strands Agents](/docs/frameworks/strands-agents)) records every tool, the tools an `MCPClient` gets from AgentCore Gateway included.
- **Other frameworks:** wrap the tools with the framework's adapter ([For your framework](/docs/frameworks)).
- **MCP tools without a framework adapter:** put the signafAIde gateway between the MCP client and AgentCore Gateway: `npx -y signafaide gateway --agent support-bot -- npx -y mcp-remote <AgentCore Gateway URL>`, giving `mcp-remote` the gateway's bearer token with `--header`. Every call through it is recorded before it is forwarded. Calls that reach AgentCore Gateway by another route are not.

## Keys and local state

A Runtime session keeps no disk for the next one, so treat each as an ephemeral instance ([production guide](/docs/production)):

- **Agent keys** from AWS Secrets Manager: make one per agent name with `signafaide keys create --agent support-bot --print`, store the line, and hand it to the container as `SIGNAFAIDE_AGENT_KEY_LIVE_SUPPORT_BOT`, or in code with `signafaide.init(key_provider=...)` reading Secrets Manager.
- **`SIGNAFAIDE_HOME`** on storage that outlives the session when the runtime gives you one; otherwise `/tmp/signafaide`, with `SIGNAFAIDE_HEAD_FILE` or `on_head` writing the newest signed heads to S3, so an auditor can still show nothing was cut from the end.
- **One agent name is one chain with one writer.** Sessions that run at the same time need their own agent names (and keys), or the witness refuses the second chain (`chain_conflict`).
- **A clean stop.** Call `signafaide.flush()` before a response returns and `signafaide.stop()` when the session ends, so each start after it is a clean restart.
- **The API key** (`SIGNAFAIDE_API_KEY`) from Secrets Manager too.

## Hosts to allow

A Runtime in a VPC, or behind a proxy, must allow outbound HTTPS to `api.signafaide.co.uk` (the witness) and `signafaide.co.uk` (the published service keys), or your own witness when self-hosted. Nothing else is needed at run time; an auditor's `signafaide-verify` asks `mempool.space` for public timestamps, never the agent.

## What is recorded and what is not

- **Recorded.** The tool calls in your agent code, as on any machine.
- **Not recorded.** Calls AgentCore makes outside your code (its built-in code interpreter and browser tools, unless your code calls them through a recorded tool), and anything a session wrote but did not send before it ended.
- **Evidence, not certification.** The records support evidence for what the agent called and when; they do not show that a call was right.

Next: action groups of Bedrock Agents. [Amazon Bedrock Agents](/docs/frameworks/bedrock-agents)
