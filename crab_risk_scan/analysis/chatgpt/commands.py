"""Handlers of `crab-risk-scan analysis chatgpt sign-in|sign-out|status`, the accounts behind the `chatgpt` analysis
provider. The command line is declared in `analysis/cli.py`, so building it never imports this package; `run`
dispatches here. Messages never contain tokens or the authorization URL.
"""
import sys
import time


def run(args):
    return {"sign-in": run_sign_in, "sign-out": run_sign_out, "status": run_status}[args.chatgpt_command](args)


def _fail(verb, message):
    print(f"crab-risk-scan analysis chatgpt {verb}: error: {message}", file=sys.stderr)
    return 2


def _explain(error):
    """Fixed text for a ProviderError or a temporary refusal (remote.base.Retry); never response text."""
    from . import oauth
    token = getattr(error, "token", None)
    if token == "network_policy":
        return f"the network policy does not allow analysis connections to {oauth.ISSUER} and {oauth.API_URL}"
    if token in ("connection", "timeout"):
        return "cannot reach OpenAI"
    if token == "session_expired":
        return "the ChatGPT session expired or was disconnected; run `crab-risk-scan analysis chatgpt sign-in`"
    if token == "unavailable":
        return "OpenAI is temporarily unavailable; try again later"
    return token or "error"


def _transport(args):
    from ... import netpolicy
    from ..remote.base import Transport
    from . import oauth
    return Transport(netpolicy.load(args.network_policy), origins=oauth.origins(), timeout=60)


def _selected(store, account):
    record = store.find(account) if account else store.active()
    if record is None:
        raise LookupError("no saved ChatGPT account matches --account" if account else
                          "no ChatGPT account is signed in; run `crab-risk-scan analysis chatgpt sign-in`")
    return record


def run_sign_in(args):
    from ... import netpolicy
    from ..providers import ProviderError
    from ..remote.base import Retry
    from . import oauth
    from .store import Store, StoreError
    try:
        record = oauth.sign_in(_transport(args), Store(), add_account=args.add_account, account=args.account,
                               reconsent=args.reconsent, timeout=args.timeout)
    except (oauth.SignInError, StoreError, netpolicy.PolicyError) as exc:
        return _fail("sign-in", exc)
    except (ProviderError, Retry) as exc:
        return _fail("sign-in", _explain(exc))
    usage = "enabled" if record.plan_usage else "not enabled"
    print(f"Signed in to ChatGPT as {record.label}. ChatGPT plan usage: {usage}.", file=sys.stderr)
    return 0


def run_sign_out(args):
    from ... import netpolicy
    from ..providers import ProviderError
    from ..remote.base import Retry
    from . import oauth
    from .store import Store, StoreError
    try:
        store = Store()  # refuses a network path before touching it
        record = _selected(store, args.account)
        confirmed = oauth.sign_out(_transport(args), store, record.id)
    except (LookupError, oauth.SignInError, StoreError, netpolicy.PolicyError) as exc:
        return _fail("sign-out", exc)
    except (ProviderError, Retry) as exc:
        return _fail("sign-out", _explain(exc))
    print(f"Signed out of {record.label}; its tokens were removed from this computer.", file=sys.stderr)
    if not confirmed:
        print("warning: OpenAI did not confirm the revocation. Disconnect CRAB in ChatGPT Settings to end the "
              "session there.", file=sys.stderr)
    return 0


def _when(moment):
    return "unknown" if moment is None else time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(moment))


def run_status(args):
    from ... import netpolicy
    from ..providers import ProviderError
    from ..remote.base import Retry
    from . import oauth
    from .store import Store, StoreError
    try:
        store = Store()
        records = store.records()
        active = store.active()
    except StoreError as exc:
        return _fail("status", exc)
    if not records:
        print("No ChatGPT account is saved. Run `crab-risk-scan analysis chatgpt sign-in`.")
        return 0
    for record in records:
        marker = " (active)" if active is not None and record.id == active.id else ""
        state = ("sign-in not completed" if record.subject is None else "signed out" if not record.signed_in
                 else "enabled" if record.plan_usage else "not enabled")
        print(f"{record.label}{marker}")
        print(f"  ChatGPT plan usage: {state}")
        if record.signed_in:
            print(f"  access token expires: {_when(record.expires_at)} (renewed automatically)")
        elif record.subject is None:
            print(f"  continue with: crab-risk-scan analysis chatgpt sign-in --account {record.label}")
        print(f"  granted scopes: {' '.join(record.scopes) or 'none'}")
    print(f"Manage usage: {oauth.USAGE_URL}")
    if not args.models:
        return 0
    if active is None:
        return _fail("status", "no active ChatGPT account; run `crab-risk-scan analysis chatgpt sign-in`")
    try:
        transport = _transport(args)
        fresh = oauth.ensure_fresh(transport, store, active.id)
        status, models, _, _ = oauth.models(transport, fresh.access_token, fresh.secrets())
    except (StoreError, netpolicy.PolicyError) as exc:
        return _fail("status", exc)
    except (ProviderError, Retry) as exc:
        return _fail("status", _explain(exc))
    if status != 200:
        return _fail("status", f"OpenAI did not return the model list (HTTP {status})")
    print(f"Models for {active.label}:")
    for slug, name in models:
        print(f"  {slug}" + (f" ({name})" if name != slug else ""))
    return 0
