package tasks

// The method guards for a script nobody read. The server only sends such a
// script when it can see it just reads (app/pocsafety.py); these hold the
// two HTTP clients a script has to the same rule at run time, where values
// built by the script are visible. They are not a boundary: a script that
// opens its own socket goes round them, and is held by the cage's caps.

// guardRequests is the most requests one run may make through a guard.
const guardRequests = "30"

// pyGuard is put in front of pyWrapper for an unattended run. http.client is
// what urllib and requests both send through, TLS or not.
const pyGuard = `import http.client, os, sys
_sent = [0]
_put = http.client.HTTPConnection.putrequest
def _blocked(why):
    print("blocked: " + why, file=sys.stderr, flush=True)
    sys.stdout.flush()
    os._exit(2)
def _guarded(self, method, url, *a, **k):
    _sent[0] += 1
    if str(method).upper() not in ("GET", "HEAD", "OPTIONS"):
        _blocked("it tried to send a " + str(method)[:20] + " request")
    if _sent[0] > ` + guardRequests + `:
        _blocked("more than ` + guardRequests + ` requests")
    return _put(self, method, url, *a, **k)
http.client.HTTPConnection.putrequest = _guarded
`
