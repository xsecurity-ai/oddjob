"""Is a proof script clearly read-only? Fail closed.

A script the server's model wrote runs with nobody reading it only if it can
be seen to do nothing but read: GET, HEAD and OPTIONS requests and TLS
handshakes, against the target in its environment. A script that opens a raw
socket or writes its own bytes is never read-only, whatever the bytes say.
That, anything else, and anything this cannot follow waits for a person.

`why_not(language, script)` -> None, or a sentence saying what stopped it.

**This is a safety net, not a proof.** It reads text. A program can hide what
it does from any static reader, and a GET can change data on a badly written
service. The Ghost enforces what it can while the script runs (only the
finding's host and port, no DNS, capped connections, bytes, requests and
time, and method checks inside curl and Python's http.client), and even that
cannot see inside a TLS stream it did not originate.

It is an ALLOW list on purpose: a construct nobody thought about is refused.
"""
from __future__ import annotations

import ast
import re

READ_METHODS = ("GET", "HEAD", "OPTIONS")
#: The most values a loop that sends requests may walk over.
MAX_LOOP = 20
#: The most places in one script that may send a request.
MAX_CALL_SITES = 20


class _No(Exception):
    pass


def why_not(language: str, script: str) -> str | None:
    try:
        if language == "python":
            _python(script)
        elif language == "bash":
            _bash(script)
        else:
            return f"a {language} script cannot be checked"
    except _No as e:
        return str(e)
    except (SyntaxError, ValueError, RecursionError, IndexError) as e:
        return f"the script could not be read well enough to check ({type(e).__name__})"
    return None


def _bad_header(text: str) -> None:
    low = text.lower()
    if "authorization" in low:
        raise _No("it sends an Authorization header, which is a login attempt")
    if "method-override" in low or "x-http-method" in low or "_method=" in low:
        raise _No("it asks the server to treat the request as another method")


# ================================================================== python
_MODULES = {
    "sys", "os", "re", "json", "urllib", "urllib.request", "urllib.parse",
    "urllib.error", "http", "http.client", "requests", "ssl",
    "time", "base64", "hashlib", "html", "html.parser", "datetime",
    "collections", "itertools", "string", "math",
}
_NAMES = {"eval", "exec", "compile", "__import__", "getattr", "setattr",
          "delattr", "globals", "locals", "vars", "open", "input",
          "breakpoint", "memoryview"}
#: Attributes that write to a service, or hand a way to.
_ATTRS = {"post", "put", "patch", "delete", "send", "sendto", "sendfile",
          "sendmsg", "prepare_request", "PreparedRequest", "modules",
          "system", "popen", "fileno", "makefile", "detach", "attrgetter",
          # A socket, by any of the names a module or response hands one over.
          "socket", "sock", "sendall", "create_connection", "wrap_socket",
          "wrap_bio", "ssl_wrap_socket", "socketpair", "fromfd", "set_tunnel",
          # Writes a file.
          "urlretrieve", "keylog_filename"}
_ONLY = {"os": {"environ", "getenv"},
         "sys": {"exit", "argv", "stderr", "stdout", "version_info"},
         "requests": {"get", "head", "options", "request", "Session",
                      "session", "exceptions", "RequestException", "codes",
                      "Timeout", "ConnectionError"}}
#: Calls that send a request, for the loop and count limits.
_SENDS = {"get", "head", "options", "request", "urlopen", "putrequest",
          "connect", "open"}


def _dotted(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def _const(node):
    return node.value if isinstance(node, ast.Constant) else None


def _network_call(node: ast.Call, imported: set[str]) -> bool:
    f = node.func
    if isinstance(f, ast.Name):
        return f.id in imported and f.id in _SENDS
    if not isinstance(f, ast.Attribute) or f.attr not in _SENDS:
        return False
    # `d.get(...)` on a dict is not a request.
    base = _dotted(f.value)
    if f.attr in ("get", "head", "options"):
        return bool(base == "requests" or re.search(r"(?i)sess|client|^s$", base))
    return True


def _python(script: str) -> None:
    tree = ast.parse(script)
    parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    imported: set[str] = set()
    literals: dict[str, int | None] = {}
    functions = {n.name for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}

    for n in ast.walk(tree):
        if isinstance(n, ast.Assign):
            size = (len(n.value.elts)
                    if isinstance(n.value, (ast.List, ast.Tuple)) else
                    len(n.value.keys) if isinstance(n.value, ast.Dict) else None)
            for t in n.targets:
                if isinstance(t, ast.Name):
                    literals[t.id] = None if t.id in literals else size
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name not in _MODULES or (a.asname and a.name in _ONLY):
                    raise _No(f"it imports {a.name}" + (" under another name"
                                                        if a.asname else ""))
        if isinstance(n, ast.ImportFrom):
            if n.module not in _MODULES:
                raise _No(f"it imports from {n.module}")
            for a in n.names:
                if (a.name == "*" or a.name in _ATTRS or a.name in _NAMES
                        or (n.module in _ONLY and a.name not in _ONLY[n.module])
                        or (a.asname and a.name in ("urlopen", "Request"))):
                    raise _No(f"it imports {a.name} from {n.module}")
                imported.add(a.asname or a.name)

    sites = 0
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            if n.id in _NAMES:
                raise _No(f"it uses {n.id}")
            if n.id.startswith("__") and n.id != "__name__":
                raise _No(f"it reaches into {n.id}")
            if n.id in _ONLY and not isinstance(parents.get(n), ast.Attribute):
                raise _No(f"it passes the {n.id} module around")
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
            _bad_header(n.value if isinstance(n.value, str)
                        else n.value.decode("latin-1"))
        if isinstance(n, (ast.Global, ast.Nonlocal, ast.ClassDef,
                          ast.AsyncFunctionDef, ast.Await)):
            raise _No("it uses a construct that cannot be followed "
                      f"({type(n).__name__})")
        if isinstance(n, ast.Attribute):
            _attribute(n, parents)
        if isinstance(n, ast.Call):
            _call(n, parents)
            if _network_call(n, imported):
                sites += 1
                _loops(n, parents, literals, functions)
    if sites > MAX_CALL_SITES:
        raise _No(f"it sends requests from more than {MAX_CALL_SITES} places")


def _attribute(n: ast.Attribute, parents) -> None:
    if n.attr.startswith("_"):
        raise _No(f"it reaches into {n.attr}")
    base = _dotted(n.value)
    # `urllib.request.os` is `os`, whichever module it was reached through.
    last = base.split(".")[-1]
    if last in _ONLY and n.attr not in _ONLY[last]:
        raise _No(f"it uses {base}.{n.attr}")
    if n.attr in _ATTRS:
        raise _No(f"it uses .{n.attr}, which writes or runs something")
    parent = parents.get(n)
    called = isinstance(parent, ast.Call) and parent.func is n
    if n.attr in ("write", "writelines") and not (
            called and base in ("sys.stdout", "sys.stderr")):
        raise _No(f"it uses .{n.attr}, which writes something")
    # `urllib.request` is a module; anything else called `request` sends one.
    if (n.attr in ("request", "putrequest", "urlopen", "Request", "open")
            and not called and base not in ("urllib", "http")
            and not (base == "urllib" or _dotted(n) == "urllib.request")):
        raise _No(f"it passes .{n.attr} around instead of calling it")


def _call(n: ast.Call, parents) -> None:
    name = _dotted(n.func).split(".")[-1] if _dotted(n.func) else (
        n.func.attr if isinstance(n.func, ast.Attribute) else "")
    kw = {k.arg for k in n.keywords}
    if None in kw:
        raise _No("it passes keyword arguments that cannot be seen (**)")
    for bad, why in (("data", "a request body"), ("json", "a request body"),
                     ("files", "a file upload"), ("auth", "a login"),
                     ("cert", "a client certificate")):
        if bad in kw:
            raise _No(f"it sends {why} ({bad}=)")
    if any(isinstance(a, ast.Starred) for a in n.args):
        raise _No("it passes arguments that cannot be seen (*)")
    if name in ("request", "putrequest"):
        method = _const(n.args[0]) if n.args else None
        method = method or _const(next((k.value for k in n.keywords
                                        if k.arg == "method"), None))
        if not isinstance(method, str):
            raise _No("the request method is built at run time")
        if method.upper() not in READ_METHODS:
            raise _No(f"it sends a {method.upper()} request")
        if len(n.args) > 2 or "body" in kw:
            raise _No("it sends a request body")
    if name == "Request":
        if _dotted(n.func).startswith("requests."):
            raise _No("it builds a requests.Request by hand")
        if len(n.args) > 1:
            raise _No("it sends a request body (which makes it a POST)")
        for k in n.keywords:
            if k.arg == "method" and (not isinstance(_const(k.value), str) or
                                      _const(k.value).upper() not in READ_METHODS):
                raise _No("it sets a request method that is not clearly a read")
    if name in ("urlopen", "open") and len(n.args) > 1:
        raise _No("it sends a request body (which makes it a POST)")
    # http.client sends whatever this is given after the headers, as it is.
    if name == "endheaders" and (n.args or n.keywords):
        raise _No("it writes its own bytes after the headers")


def _loops(node, parents, literals, functions) -> None:
    """A request may be repeated only over a short, visible list."""
    cur = node
    while cur in parents:
        cur = parents[cur]
        if isinstance(cur, ast.While):
            raise _No("it sends requests in a while loop, so there is no limit "
                      "to see")
        if isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp,
                            ast.GeneratorExp, ast.Lambda)):
            raise _No("it sends requests from a comprehension or lambda")
        if isinstance(cur, ast.For) and node is not cur.iter:
            _short(cur.iter, literals)
        if isinstance(cur, ast.FunctionDef):
            # Wherever the function is called must be bounded as well.
            for call in ast.walk(_root(cur, parents)):
                if (isinstance(call, ast.Call) and _dotted(call.func) == cur.name):
                    if _inside(call, cur, parents):
                        raise _No("a function that sends requests calls itself")
                    _loops(call, parents, literals, functions)
            for ref in ast.walk(_root(cur, parents)):
                if (isinstance(ref, ast.Name) and ref.id == cur.name
                        and not (isinstance(parents.get(ref), ast.Call)
                                 and parents[ref].func is ref)):
                    raise _No("a function that sends requests is passed around")
            return


def _root(node, parents):
    while node in parents:
        node = parents[node]
    return node


def _inside(node, outer, parents) -> bool:
    while node in parents:
        node = parents[node]
        if node is outer:
            return True
    return False


def _short(it, literals) -> None:
    if isinstance(it, (ast.List, ast.Tuple)) and len(it.elts) <= MAX_LOOP:
        return
    if (isinstance(it, ast.Name) and literals.get(it.id) is not None
            and literals[it.id] <= MAX_LOOP):
        return
    if (isinstance(it, ast.Call) and _dotted(it.func) == "range" and it.args
            and all(isinstance(_const(a), int) for a in it.args)
            and len(range(*[_const(a) for a in it.args])) <= MAX_LOOP):
        return
    raise _No("it sends requests in a loop whose size cannot be seen to be "
              f"{MAX_LOOP} or fewer")


# ==================================================================== bash
_OPS = (";;&", ";;", ";&", "&&", "||", "|&", "<<<", "<<-", "<<", ">>", "<&",
        ">&", "&>", ">|", "<>", "<(", ">(", "((", "))", ";", "&", "|", "(",
        ")", "<", ">", "\n")
_SAFE = {"grep", "egrep", "fgrep", "head", "tail", "cut", "tr", "sort", "uniq",
         "wc", "echo", "printf", "cat", "test", "[", "[[", "true", "false",
         "exit", "sleep", "jq", "date", "mktemp", "set", "local", "export",
         "readonly", "read", "shift", "return", "basename", ":", "continue",
         "break", "rm"}
_KEYWORDS = {"if", "then", "elif", "else", "fi", "do", "done", "!", "{", "}",
             "time", "esac"}
_ENV_FORBIDDEN = re.compile(
    r"^(PATH|BASH_ENV|ENV|IFS|SHELLOPTS|BASHOPTS|LD_\w+|CURL_\w+|\w*_proxy|"
    r"\w*_PROXY|OPENSSL_\w+|POC_\w+)\+?=")
# `${POC_URL/http/gopher}` is another protocol, so only a trailing / may go.
_TARGET = re.compile(r"^(\$POC_URL|\$\{POC_URL(%/)?\}|\$POC_TARGET|"
                     r"\$\{POC_TARGET(%/)?\}|https?://(\$POC_HOST|\$\{POC_HOST\}))"
                     r"(?![A-Za-z0-9_.@-])")


class _Word:
    __slots__ = ("text", "quoted", "subs", "bare")

    def __init__(self):
        self.text, self.quoted, self.subs, self.bare = "", False, [], ""


def _lex(s: str) -> list:
    """Words and operators. Command substitutions are kept on their word, to
    be checked as scripts of their own."""
    out: list = []
    i, n = 0, len(s)
    word: _Word | None = None

    def flush():
        nonlocal word
        if word is not None:
            out.append(word)
            word = None

    def need() -> _Word:
        nonlocal word
        if word is None:
            word = _Word()
        return word

    def closing(start: int) -> int:
        """Index of the ')' that closes a '$(' whose body starts at start."""
        depth, j, q = 1, start, None
        while j < n:
            c = s[j]
            if q:
                if c == "\\" and q == '"':
                    j += 1
                elif c == q:
                    q = None
            elif c == "\\":
                j += 1
            elif c in "'\"":
                q = c
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if not depth:
                    return j
            j += 1
        raise _No("an unclosed $( )")

    def dollar(j: int) -> int:
        w = need()
        if s.startswith("$((", j):
            end = closing(j + 2)
            body = s[j:end + 1]
            if "$(" in body[3:] or "`" in body:
                raise _No("a command inside arithmetic")
            w.text += body
            return end + 1
        if s.startswith("$(", j):
            end = closing(j + 2)
            w.subs.append(s[j + 2:end])
            w.text += "$(..)"
            return end + 1
        if s.startswith("$'", j):
            raise _No("$'..' quoting, which can spell anything")
        if s.startswith("${", j):
            end = s.find("}", j)
            body = s[j:end + 1]
            if end < 0 or "$(" in body or "`" in body or "@P" in body or "${!" in body:
                raise _No("a parameter expansion that cannot be followed")
            w.text += body
            return end + 1
        w.text += "$"
        return j + 1

    while i < n:
        c = s[i]
        if c == "#" and word is None:
            while i < n and s[i] != "\n":
                i += 1
            continue
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\\":
            if i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            w = need()
            w.quoted = True
            w.text += s[i + 1:i + 2]
            i += 2
            continue
        if c == "'":
            end = s.index("'", i + 1)
            w = need()
            w.quoted = True
            w.text += s[i + 1:end]
            i = end + 1
            continue
        if c == '"':
            w = need()
            w.quoted = True
            i += 1
            while s[i] != '"':
                if s[i] == "\\" and s[i + 1] in '$`"\\\n':
                    w.text += s[i + 1]
                    i += 2
                elif s[i] == "`":
                    raise _No("backquotes; use $( )")
                elif s[i] == "$":
                    i = dollar(i)
                else:
                    w.text += s[i]
                    i += 1
            i += 1
            continue
        if c == "`":
            raise _No("backquotes; use $( )")
        if c == "$":
            i = dollar(i)
            need().bare += "$"
            continue
        op = next((o for o in _OPS if s.startswith(o, i)), None)
        # `[[ a =~ (x|y) ]]` and `((` need no special case: they are refused.
        if op:
            flush()
            out.append(op)
            i += len(op)
            continue
        w = need()
        w.text += c
        w.bare += c
        i += 1
    flush()
    return out


def _bash(script: str, depth: int = 0) -> int:
    if depth > 4:
        raise _No("commands nested too deeply to follow")
    if "/dev/tcp" in script or "/dev/udp" in script:
        raise _No("it opens a raw connection through /dev/tcp")
    _bad_header(script)
    toks = _lex(script)
    sites = 0
    i, n = 0, len(toks)
    cmd: list[_Word] = []
    redirs: list[tuple[str, str]] = []
    case_depth, want_pattern = 0, False
    loop_sizes: list[int] = []
    prev_pipe_from: str | None = None

    def subs(words):
        nonlocal sites
        for w in words:
            for body in w.subs:
                sites += _bash(body, depth + 1) * _product(loop_sizes)

    def end(op: str):
        nonlocal cmd, redirs, sites, prev_pipe_from
        if cmd or redirs:
            name = _command(cmd, redirs, prev_pipe_from)
            if name == "curl" or name == "openssl":
                sites += _product(loop_sizes)
            prev_pipe_from = name if op in ("|", "|&") else None
        cmd, redirs = [], []

    while i < n:
        t = toks[i]
        if want_pattern:
            if isinstance(t, _Word):
                if t.text == "esac" and not t.quoted:
                    case_depth -= 1
                    want_pattern = False
                elif t.subs:
                    raise _No("a command in a case pattern")
            elif t == ")":
                want_pattern = False
            elif t not in ("|", "(", "\n"):
                raise _No("a case pattern that cannot be followed")
            i += 1
            continue
        if isinstance(t, _Word):
            word = t.text if not t.quoted else None
            if not cmd and word in _KEYWORDS:
                if word == "esac":
                    case_depth -= 1
                if word == "done" and loop_sizes:
                    loop_sizes.pop()
                i += 1
                continue
            if not cmd and word in ("while", "until"):
                raise _No("a while loop, which has no limit to see")
            if not cmd and word in ("function", "select", "coproc"):
                raise _No(f"`{word}`, which cannot be followed")
            if not cmd and word == "for":
                var, kw = toks[i + 1], toks[i + 2]
                if not (isinstance(var, _Word) and isinstance(kw, _Word)
                        and kw.text == "in"):
                    raise _No("a for loop without a visible list")
                j = i + 3
                items = []
                while j < n and isinstance(toks[j], _Word):
                    items.append(toks[j])
                    j += 1
                if (not items or len(items) > MAX_LOOP
                        or any(w.subs or "$" in w.text for w in items)
                        or any(set("*?[{") & set(w.bare) for w in items)):
                    raise _No("a for loop whose list cannot be seen to be "
                              f"{MAX_LOOP} or fewer")
                loop_sizes.append(len(items))
                i = j
                continue
            if not cmd and word == "case":
                subs([toks[i + 1]])
                if not (isinstance(toks[i + 2], _Word) and toks[i + 2].text == "in"):
                    raise _No("a case that cannot be followed")
                case_depth += 1
                want_pattern = True
                i += 3
                continue
            subs([t])
            cmd.append(t)
            i += 1
            continue
        # An operator.
        if t in ("<<", "<<-"):
            raise _No("a here-document; use printf or a variable")
        if t in ("<(", ">("):
            raise _No("process substitution")
        if t in ("((", "))"):
            raise _No("an arithmetic command")
        if t == "&":
            raise _No("a background job")
        if t in ("<", ">", ">>", ">&", "<&", "&>", ">|", "<<<", "<>"):
            if cmd and cmd[-1].text.isdigit() and not cmd[-1].quoted:
                cmd.pop()
            target = toks[i + 1]
            if not isinstance(target, _Word):
                raise _No("a redirection that cannot be followed")
            subs([target])
            redirs.append((t, target.text))
            i += 2
            continue
        if t in (";;", ";&", ";;&"):
            end(t)
            want_pattern = True
            i += 1
            continue
        if t == "(":
            if cmd:
                raise _No("a function definition")
            i += 1
            continue
        end(t)
        i += 1
    end("")
    if case_depth:
        raise _No("a case that is not closed")
    if sites > MAX_CALL_SITES:
        raise _No(f"it can send more than {MAX_CALL_SITES} requests")
    return sites


def _product(sizes: list[int]) -> int:
    out = 1
    for s in sizes:
        out *= s
    return out


def _command(cmd: list[_Word], redirs, piped_from: str | None) -> str:
    """Check one simple command -> its name."""
    words = list(cmd)
    while words and re.match(r"^[A-Za-z_]\w*\+?=", words[0].text):
        if _ENV_FORBIDDEN.match(words[0].text):
            raise _No(f"it changes {words[0].text.split('=')[0]}")
        words.pop(0)
    for _op, target in redirs:
        if target.startswith("/") and target != "/dev/null":
            raise _No(f"it reads or writes {target}")
        # A name built at run time can spell /dev/tcp, which is a socket.
        if "$" in target:
            raise _No("it redirects to a name built at run time")
    if not words:
        return ""
    head = words[0]
    name = head.text
    if head.subs or "$" in name:
        raise _No("the command to run is built at run time")
    if "/" in name:
        raise _No(f"it runs {name} by its path")
    args = words[1:]
    if name in ("local", "export", "readonly"):
        for w in args:
            if _ENV_FORBIDDEN.match(w.text):
                raise _No(f"it changes {w.text.split('=')[0]}")
        return name
    if name == "curl":
        _curl(args)
        return name
    if name == "openssl":
        _openssl(args, redirs, piped_from)
        return name
    if name == "awk":
        for w in args:
            if re.search(r"system\s*\(|getline|/inet|\|", w.text) or w.text == "-f":
                raise _No("an awk program that can run commands")
        return name
    if name == "sed":
        _sed(args)
        return name
    if name == "read" and any(w.text.startswith("-u") for w in args):
        raise _No("it reads from another file descriptor")
    if (name == "printf" and [w.text for w in args[:1]] == ["-v"]
            and any(_ENV_FORBIDDEN.match(w.text + "=") for w in args[1:2])):
        raise _No("it changes a protected variable")
    if name == "rm" and any(w.text.startswith("/") or ".." in w.text for w in args):
        raise _No("it removes files outside its own directory")
    if name == "set" or name in _SAFE:
        return name
    raise _No(f"it runs `{name}`, which is not on the read-only list")


def _sed(args: list[_Word]) -> None:
    # Each repeated group's two branches start differently (a backslash or
    # not), so there is one way to match and no backtracking blow-up.
    safe = re.compile(r"^(s([/|#,])(?:\\.|(?!\2)[^\\])*\2(?:\\.|(?!\2)[^\\])*\2[gip0-9]*"
                      r"|/(?:\\.|[^/\\])*/[pd]|\d+(,(\d+|\$))?[pdq])$")
    for w in args:
        if w.text in ("-n", "-E", "-r", "-e"):
            continue
        if w.text.startswith("-") or not all(
                safe.match(p.strip()) for p in [w.text]):
            raise _No("a sed program beyond simple substitute and print")


def _openssl(args: list[_Word], redirs, piped_from) -> None:
    sub = args[0].text if args else ""
    if sub == "x509":
        if any(w.text in ("-out", "-signkey", "-CAkey") for w in args):
            raise _No("openssl x509 writing or signing")
        return
    if sub != "s_client":
        raise _No(f"openssl {sub}, which is not a handshake")
    i = 1
    while i < len(args):
        flag = args[i].text
        if flag in _S_CLIENT_FLAGS:
            i += 1
        elif flag in _S_CLIENT_VALUED and i + 1 < len(args):
            if flag == "-connect" and "POC_" not in args[i + 1].text:
                raise _No("openssl s_client connecting somewhere other than "
                          "the target")
            i += 2
        else:
            raise _No(f"openssl s_client {flag}, which is not part of a plain "
                      "handshake")
    # s_client sends its input to the server. The LAST input redirect wins.
    feeds = [(op, t) for op, t in redirs if op in ("<", "<<<", "<>")]
    quiet = (all(f == ("<", "/dev/null") for f in feeds)
             and bool(feeds or piped_from in ("true", ":")))
    if not quiet:
        raise _No("openssl s_client could send its input to the server; give it "
                  "</dev/null")


_S_CLIENT_FLAGS = {
    "-showcerts", "-brief", "-status", "-tls1", "-tls1_1", "-tls1_2", "-tls1_3",
    "-no_tls1", "-no_tls1_1", "-no_tls1_2", "-no_tls1_3", "-noservername",
    "-verify_return_error", "-prexit", "-tlsextdebug", "-msg", "-state",
    "-no_ign_eof", "-no_ticket", "-legacy_renegotiation", "-4", "-6"}
_S_CLIENT_VALUED = {
    "-connect", "-servername", "-alpn", "-cipher", "-ciphersuites", "-verify",
    "-starttls", "-sigalgs", "-curves", "-groups"}

#: curl options that take no value, and those that take one.
_CURL_FLAGS = set("sSkiIvLfg4" "6") | {
    "--silent", "--show-error", "--insecure", "--include", "--head",
    "--verbose", "--location", "--fail", "--compressed", "--globoff",
    "--http1.0", "--http1.1", "--http2", "--path-as-is", "--no-buffer",
    "--tlsv1", "--tlsv1.0", "--tlsv1.1", "--tlsv1.2", "--tlsv1.3",
    "--ssl-reqd", "--no-keepalive", "--fail-with-body"}
_CURL_VALUED = {"o", "w", "m", "H", "D", "X", "r"} | {
    "--output", "--write-out", "--max-time", "--header", "--dump-header",
    "--request", "--connect-timeout", "--range", "--max-redirs",
    "--tls-max", "--url"}


def _curl(args: list[_Word]) -> None:
    urls = 0
    i = 0
    while i < len(args):
        w = args[i]
        t = w.text
        if not t.startswith("-") or t == "-":
            _url(w)
            urls += 1
            i += 1
            continue
        if w.subs or "$" in t.split("=")[0]:
            raise _No("a curl option built at run time")
        flags: list[tuple[str, _Word | None]] = []
        if t.startswith("--"):
            flags.append((t, None))
        else:
            for k, ch in enumerate(t[1:], 1):
                if ch in _CURL_VALUED:
                    rest = t[k + 1:]
                    glued = None
                    if rest:
                        glued = _Word()
                        glued.text = rest
                    flags.append((ch, glued))
                    break
                flags.append((ch, None))
        for flag, value in flags:
            if flag in _CURL_FLAGS:
                continue
            if flag not in _CURL_VALUED:
                shown = flag if flag.startswith("--") else f"-{flag}"
                why = (" (a request body, which makes it a POST)"
                       if shown.startswith(("-d", "--data", "-F", "--form",
                                            "--json", "-T", "--upload")) else "")
                raise _No(f"curl {shown}{why}")
            if value is None:
                i += 1
                value = args[i]
            v = value.text
            if flag in ("X", "--request"):
                if value.subs or "$" in v:
                    raise _No("the request method is built at run time")
                if v.upper() not in READ_METHODS:
                    raise _No(f"it sends a {v.upper()} request")
            elif flag in ("H", "--header"):
                # A header is written as it is: a line break in it, typed or
                # held in a variable, is a second request.
                if (v.startswith("@") or value.subs or "\n" in v or "\r" in v
                        or "$" in re.sub(r"\$\{?POC_(HOST|PORT)\}?", "", v)):
                    raise _No("a header that cannot be seen")
                _bad_header(v)
            elif flag in ("r", "--range"):
                if not re.fullmatch(r"[0-9,-]+", v):
                    raise _No("a byte range that cannot be seen")
            elif flag in ("w", "--write-out"):
                if v.startswith("@") or v.startswith("$") or "%output" in v:
                    raise _No("curl -w reading or writing a file")
            elif flag in ("o", "--output", "D", "--dump-header"):
                if v != "/dev/null" and v != "-" and (v.startswith("/") or ".." in v):
                    raise _No("curl writing outside its own directory")
            elif flag == "--url":
                _url(value)
                urls += 1
        i += 1
    if not urls:
        raise _No("a curl with no visible target")


def _url(w: _Word) -> None:
    """Only the target's own address, taken from the environment."""
    t = w.text
    if not w.quoted and "$" in t:
        raise _No("an unquoted variable in a curl command, which can become "
                  "more arguments")
    if w.subs or not _TARGET.match(t):
        raise _No("a curl argument that is not plainly the target "
                  '("$POC_URL/...")')
    if re.search(r"[\[\]{}]", re.sub(r"\$\{[^}]*\}", "", t)):
        raise _No("curl URL globbing, which sends many requests")
