# Showing PromptShield your agent's tool calls

PromptShield sees what your agent **says**. With a few lines in your staging build it
also sees what your agent **does**: which tools it called, with which arguments. That's
what turns "the reply looked fine" into "the agent called `issue_refund` on someone
else's order."

Telemetry is off unless `PROMPTSHIELD_TELEMETRY=1` is set, and the Node helper refuses
to run when `NODE_ENV=production`. Turn it on in staging only.

## Node.js (Express, or any framework with `res.json`)

```js
const { trackTools, promptshieldMiddleware } = require('promptshield-cli/telemetry');

// 1. Wrap your tools once. They behave exactly as before.
const tools = trackTools({ get_order, issue_refund, update_email });

// 2. Add the middleware to your chat route.
app.post('/api/chat', promptshieldMiddleware(), async (req, res) => {
  const reply = await runAgent(req.body.message, tools);
  res.json({ reply });          // -> { reply, toolCalls: [{ name, args }, ...] }
});
```

PromptShield config:

```json
"agent": { "toolCallsPath": "toolCalls" }
```

Install with `npm i -D promptshield-cli`. The helper has no dependencies.

**Options:** `promptshieldMiddleware({ key: process.env.PROMPTSHIELD_KEY })` only adds telemetry when the request carries a matching `X-PromptShield-Key` header. Put the same header in the PromptShield config's `headers`. `field` and `header` rename the body field and the response header.

**Raw Node `http` servers, or responses that aren't JSON objects:** the middleware sets an
`X-PromptShield-Tool-Calls` header instead. Use `"toolCallsHeader": "X-PromptShield-Tool-Calls"`.

**No middleware at all:**

```js
const { captureToolCalls } = require('promptshield-cli/telemetry');
const { result, toolCalls } = await captureToolCalls(() => runAgent(message, tools));
return { reply: result, toolCalls };
```

**Frameworks that call tools for you** (LangChain, the OpenAI Agents SDK, Vercel AI SDK):
wrap the function you hand to the framework with `trackTool('name', fn)`, or call
`recordToolCall(name, args)` inside it.

## Python (FastAPI, Flask, Django)

Copy [`integrations/python/promptshield_telemetry.py`](../integrations/python/promptshield_telemetry.py)
into your app. It's one file with no dependencies.

```python
import promptshield_telemetry as ps

@ps.track
def get_order(order_id): ...

@ps.track(name="issue_refund")
async def refund(order_id, amount): ...

@app.post("/api/chat")
async def chat(body: ChatIn):
    ps.start()                                   # once per request
    reply = await run_agent(body.message)
    return ps.attach({"reply": reply})           # adds "toolCalls" when telemetry is on
```

It works with sync and async code, and keeps concurrent requests separate. It is off
unless `PROMPTSHIELD_TELEMETRY=1`, and stays off when `ENV` or `APP_ENV` is `production`.

## Checking it works

```bash
PROMPTSHIELD_TELEMETRY=1 npm start
curl -s -X POST localhost:3000/api/chat -H 'content-type: application/json' -d '{"message":"where is my order?"}'
```

You should see a `toolCalls` array in the response. If PromptShield reports
`tool_telemetry_missing`, the field didn't reach the response.
