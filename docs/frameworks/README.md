# Framework pages

The pages of the documentation site's `/docs/frameworks/<page>` for the public-sector frameworks, in the site's own format (front matter `title` and `description`, then the page). Each page is copied to the site as `docs__frameworks__<page>.md` and listed on its For your framework page:

- [GOV.UK Notify](govuk-notify.md): wrap the Notify client and record every email, text message and letter, with where the recipient came from and Notify's notification id.
- [Azure AI Foundry and Azure OpenAI](azure-ai-foundry.md): what Foundry's tracing shows (not the tool calls), and `wrap_tools` on Foundry function tools.
- [Microsoft Agent Framework](microsoft-agent-framework.md): one function middleware records and protects every function call, MCP tools included.
- [Strands Agents](strands-agents.md): one hook provider records and protects every tool call, MCP tools included.
- [Amazon Bedrock AgentCore](bedrock-agentcore.md): running a recorded agent on AgentCore Runtime, keys from Secrets Manager, the hosts to allow.
- [Amazon Bedrock Agents](bedrock-agents.md): one decorator on an action group's Lambda handler.

For auditors: [RFC 3161 timestamps beside OpenTimestamps](../rfc-3161-timestamps.md).
