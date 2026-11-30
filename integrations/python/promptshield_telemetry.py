# promptshield_telemetry.py - copy this file into your Python app.
# Records tool calls per request so PromptShield can see what your agent did.
import contextvars, functools, inspect, json, os

_calls = contextvars.ContextVar("promptshield_tool_calls", default=None)

def enabled():
    on = os.getenv("PROMPTSHIELD_TELEMETRY", "").lower() in ("1", "true", "yes", "on")
    return on and os.getenv("ENV", os.getenv("APP_ENV", "")).lower() != "production"

def start():
    """Call at the start of each chat request. Returns the list that fills up."""
    calls = [] if enabled() else None
    _calls.set(calls)
    return calls

def record(name, args=None):
    calls = _calls.get()
    if calls is not None and len(calls) < 50:
        try:
            json.dumps(args)
        except TypeError:
            args = str(args)
        calls.append({"name": name, "args": args if args is not None else {}})

def track(fn=None, *, name=None):
    """Decorator for tool functions (sync or async): @track or @track(name="get_order")."""
    def wrap(f):
        tool = name or f.__name__
        if inspect.iscoroutinefunction(f):
            @functools.wraps(f)
            async def a(*args, **kwargs):
                record(tool, kwargs or list(args))
                return await f(*args, **kwargs)
            return a
        @functools.wraps(f)
        def s(*args, **kwargs):
            record(tool, kwargs or list(args))
            return f(*args, **kwargs)
        return s
    return wrap(fn) if fn else wrap

def attach(body: dict, field="toolCalls"):
    """Add the recorded calls to your JSON response (only when telemetry is on)."""
    calls = _calls.get()
    if calls is not None:
        body = {**body, field: calls}
    return body
