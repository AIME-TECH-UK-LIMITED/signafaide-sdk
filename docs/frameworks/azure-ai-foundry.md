---
title: Audit trail for Azure AI Foundry and Azure OpenAI
description: Record and protect the tool calls of agents on Azure AI Foundry and Azure OpenAI: what Foundry tracing shows, and the change that records them.
---
# Audit trail for Azure AI Foundry and Azure OpenAI

Agents on Azure call their tools in one of three ways, and each is recorded differently.

| how the agent is built | what records its tool calls |
|---|---|
| Foundry Agent Service (`azure-ai-agents`), function tools the SDK runs in your process | `wrap_tools` on the functions, before they go into `FunctionTool` |
| Microsoft Agent Framework, with a Foundry or Azure OpenAI chat client | `SignafaideMiddleware`, see [Microsoft Agent Framework](/docs/frameworks/microsoft-agent-framework) |
| Azure OpenAI through the OpenAI SDK, with the OpenAI Agents SDK or LangChain | the adapter of that framework: [OpenAI Agents SDK](/docs/frameworks/openai-agents), [LangChain](/docs/frameworks/langchain) |

## What the Foundry tracing shows

The span processor records an agent's tool calls from its OpenTelemetry traces when a span says it is a tool call ([OpenTelemetry](/docs/frameworks/opentelemetry)). We tested whether Foundry's own tracing gives such spans: a real `AgentsClient` (azure-ai-agents 1.1.0) ran `runs.create_and_process` with a local function tool, traced by Microsoft's `AIAgentsInstrumentor` into a tracer provider with the span processor, the service's HTTP answered with the run objects of the Agent Service REST API.

The function ran, and the span processor recorded nothing. azure-ai-agents opens no `execute_tool` span for a function it runs: the call shows only as a `gen_ai.tool.message` event on the `submit_tool_outputs` span, after the function returned, and Microsoft's `trace_function` decorator names its span after the function without marking it as a tool call. Foundry traces are useful for watching runs; they do not record tool calls for signafAIde. The test is `python/tests/test_azure_foundry.py`, and the spans it saw are in `python/tests/fixtures/azure-ai-agents-spans.json`.

## The change

A Foundry function tool is a plain Python function, so `wrap_tools` records it, and the Agent Service still reads its signature and docstring through the wrapper:

```python
import signafaide
from azure.ai.agents import AgentsClient
from azure.ai.agents.models import FunctionTool, ToolSet

lookup_case, close_case = signafaide.wrap_tools([lookup_case, close_case], agent="casework-bot")

toolset = ToolSet()
toolset.add(FunctionTool(functions={lookup_case, close_case}))
client.enable_auto_function_calls(toolset)
run = client.runs.create_and_process(thread_id=thread.id, agent_id=agent.id)
```

Each call is a `decision` before the function runs and an `outcome` after it. `strict=True` (or `"protect": true` in `signafaide.checks.json`) makes a function run only once signafAIde allows it.

## What is recorded and what is not

- **Recorded.** Every call of a wrapped function the Agent Service asks your process to run: its arguments, then its result or error.
- **Not recorded.** Tools that run inside Azure: code interpreter, file search, Bing grounding, Azure AI Search, Azure Functions and OpenAPI tools called by the service. No wrapper in your process sees them. An MCP server can be put behind the [MCP gateway](/docs/frameworks/mcp) when your process starts it.
- **Evidence, not certification.** The records support evidence for what the agent called and when, checked offline by an auditor; they do not show that a call was right.

Next: the same agent built with Agent Framework. [Microsoft Agent Framework](/docs/frameworks/microsoft-agent-framework)
