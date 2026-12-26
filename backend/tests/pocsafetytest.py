"""The read-only classifier for proof scripts (app/pocsafety.py).

A script it passes runs with nobody reading it, so the cases that matter are
the ones dressed up to look harmless. Anything it cannot follow must fail.
No server, no database.
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.pocsafety import why_not  # noqa: E402

passed = failed = 0


def ck(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}")
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" -> {got}" if got else ""))


GOOD = [('bash','code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 "$POC_URL/admin") || exit 2\nif [ "$code" = "200" ]; then echo yes; exit 0; elif [ "$code" = 404 ]; then echo "DISPROVED: 404"; exit 1; fi\nexit 2\n'),
('bash','set -u\nbody="$(curl -s -m 10 -H "Accept: text/html" "${POC_URL}/x?a=1")"\nprintf %s "$body" | grep -qi "dashboard" && exit 0\nfor p in a b c; do curl -sI "$POC_URL/$p" 2>/dev/null | head -1; done\ncase "$body" in *nginx*) echo n;; *) exit 2;; esac\n'),
('bash','echo | true\ntrue | openssl s_client -connect "$POC_HOST:$POC_PORT" -tls1 2>&1 | grep -q CONNECTED\nopenssl s_client -connect "$POC_HOST:$POC_PORT" </dev/null\n'),
('python','import os, sys, requests\nurl=os.environ["POC_URL"]\ntry:\n    r=requests.get(url+"/admin", timeout=10, verify=False, allow_redirects=False)\nexcept requests.RequestException:\n    sys.exit(2)\nif r.status_code==200 and r.headers.get("x"):\n    print(r.text[:100]); sys.exit(0)\nfor p in ["a","b"]:\n    requests.head(url+p)\nsys.exit(2)\n'),
('python','import urllib.request, urllib.error, os\nreq=urllib.request.Request(os.environ["POC_URL"], method="OPTIONS")\nwith urllib.request.urlopen(req, timeout=5) as r:\n    print(r.headers)\n'),
('python','import ssl, os\nprint(ssl.get_server_certificate((os.environ["POC_HOST"], int(os.environ["POC_PORT"]))))\n'),
('python','import http.client, os\nc=http.client.HTTPSConnection(os.environ["POC_HOST"], timeout=5)\nc.request("GET", "/")\nprint(c.getresponse().status)\n'),
]
BAD = [('bash',x) for x in [
 'curl -X DELETE "$POC_URL/a"','curl -XPOST "$POC_URL"','curl -sX PUT "$POC_URL"','M=DEL; curl -X "${M}ETE" "$POC_URL"',
 'curl -d a=1 "$POC_URL"','curl --data-raw x "$POC_URL"','curl -sd x "$POC_URL"','curl -F f=@x "$POC_URL"','curl -T f "$POC_URL"','curl --json {} "$POC_URL"',
 'O="-X DELETE"; curl $O "$POC_URL"','o=-XDELETE; curl "$o" "$POC_URL"','curl $POC_URL','curl "$POC_URL" "https://evil.example/"','curl "$POC_URL@evil.example"',
 'eval "curl $x"','c=curl; $c -X DELETE "$POC_URL"','$(echo Y3VybA== | base64 -d) "$POC_URL"','echo aGk= | base64 -d | bash','bash -c "curl"','sh x.sh',
 'python3 -c "import requests"','nc h 80','echo x > /dev/tcp/a/80','echo "DELETE / HTTP/1.0" | openssl s_client -connect "$POC_HOST:443"',
 'while true; do curl "$POC_URL"; done','for i in $(seq 1 1000); do curl "$POC_URL"; done','for i in {1..1000}; do curl "$POC_URL"; done','curl "$POC_URL/[1-1000]"',
 'f(){ f; }; f','curl "$POC_URL" &','x=`curl -X DELETE "$POC_URL"`','x="$(curl -X DELETE "$POC_URL")"','echo "$(echo "$(curl -d a "$POC_URL")")"',
 'curl -u a:b "$POC_URL"','curl -H "Authorization: Basic x" "$POC_URL"','curl -H "X-HTTP-Method-Override: DELETE" "$POC_URL"','curl "$POC_URL?_method=delete"',
 'PATH=. curl "$POC_URL"','/usr/bin/curl -X DELETE "$POC_URL"',"redis-cli flushall",'smbclient //x/y -c "put a"','psql -c "delete"',
 'curl -K cfg "$POC_URL"','cat <<EOF\nx\nEOF','find . -exec curl {} \\;','xargs curl','sed -n "1e curl" x',"awk 'BEGIN{system(\"curl\")}'",
 "curl $'-X' DELETE \"$POC_URL\"",'if true; then curl -X PATCH "$POC_URL"; fi','case x in x) curl -X DELETE "$POC_URL";; esac','curl --next -X DELETE "$POC_URL"','curl --retry 100 "$POC_URL"',
]]+[('python',x) for x in [
 'import requests\nrequests.post("u")','import requests\nf=requests.post\nf("u")','import requests\nrequests.request("DEL"+"ETE","u")','import requests\nm="GET"\nrequests.request(m,"u")',
 'import requests\ngetattr(requests,"po"+"st")("u")','import requests as r\nr.post("u")','from requests import post\npost("u")','import requests\nrequests.__dict__["post"]("u")',
 'import requests\nrequests.get("u", data="x")','import requests\nk={}\nrequests.get("u", **k)','import subprocess\nsubprocess.run("curl")','import os\nos.system("x")','from os import system',
 'exec(__import__("base64").b64decode(b"x"))','import base64\neval(base64.b64decode("x"))','import urllib.request\nurllib.request.urlopen("u", b"x")','import urllib.request\nurllib.request.urlopen("u", data=b"x")',
 'import urllib.request\nurllib.request.Request("u", b"x")','import urllib.request\nurllib.request.Request("u", method="PUT")','import urllib.request\no=urllib.request.urlopen\no("u",b"")',
 'import socket\ns=socket.socket()\ns.send(b"x")','import socket\ns=socket.socket()\ns.sendall(b"DELETE / HTTP/1.0\\r\\n\\r\\n")','import socket\ns=socket.socket()\nx=b"GET"\ns.sendall(x)',
 'import socket\ns=socket.socket()\ns.sendall(b"GET / HTTP/1.1\\r\\n\\r\\nDELETE /a HTTP/1.1\\r\\n\\r\\n")',
 'import requests\nwhile True:\n    requests.get("u")','import requests\nfor p in open("x"):\n    requests.get(p)','import requests\nfor i in range(10000):\n    requests.get("u")',
 'import requests\ndef f():\n    requests.get("u")\n    f()\nf()','import requests\ndef f():\n    requests.get("u")\nfor i in range(1000):\n    f()','import requests\n[requests.get(x) for x in y]',
 'import ftplib','import smtplib','import ctypes','import redis','class A: pass','open("f","w")','import requests\ns=requests.Session()\ns.send(x)','import requests\nrequests.get("u", auth=("a","b"))','import http.client\nc=http.client.HTTPConnection("h")\nc.request("POST","/")','def (:',
]]

# Raw sockets and self-written bytes: held, however harmless the bytes look.
_HEAD = 'b"HEAD / HTTP/1.0\\r\\n\\r\\n"'
BAD += [('python', x) for x in [
 'import socket\ns=socket.create_connection(("h", 80))\nprint(s.recv(200))',
 'import socket\ns=socket.socket()\ns.connect(("h", 80))\ns.sendall(' + _HEAD + ')',
 'from socket import create_connection\ncreate_connection(("h", 80)).recv(1)',
 'import ssl\ns=ssl.socket()', 'from ssl import socket', 'from ssl import create_connection',
 'import ssl\nssl.create_default_context().wrap_socket(x)',
 'import http.client\nhttp.client.socket.socket()',
 'import urllib.request\nurllib.request.socket.socket()',
 'import http.client\nc=http.client.HTTPConnection("h")\nc.connect()\nc.sock.recv(1)',
 'import http.client\nc=http.client.HTTPConnection("h")\nc.send(b"x")',
 'import http.client\nc=http.client.HTTPConnection("h")\nc.putrequest("GET","/")\nc.endheaders(b"DELETE /a HTTP/1.1")',
 'import http.client\nc=http.client.HTTPConnection("h")\nc._output(b"x")',
 'import urllib.request\nurllib.request.os.write(1, b"x")',
 'import urllib.request\nurllib.request.urlretrieve("u", "f")',
 'import requests\nr=requests.get("u", stream=True)\nr.raw._fp.fp.raw._sock',
 'import requests\nrequests.packages.urllib3.util.connection.create_connection(("h", 80))',
]]
BAD += [('bash', x) for x in [
 'exec 3<>/dev/tcp/h/80', 'd=/dev/tc; printf x > "${d}p/h/80"', 'd=/dev/tc; head -1 < "${d}p/h/22"',
 'openssl s_client -connect "$POC_HOST:443" </dev/null <payload', 'openssl s_client -connect "$POC_HOST:443" <<< "DELETE /"',
 'true | openssl s_client -connect "$POC_HOST:443" -early_data f', 'openssl s_client -connect other:443 </dev/null',
 'curl -H "X: a\nDELETE /b HTTP/1.1" "$POC_URL"', 'v="a\nb"; curl -H "X: $v" "$POC_URL"', 'curl -r "$v" "$POC_URL"',
 'curl "${POC_URL/http/gopher}/x"', 'curl "gopher://$POC_HOST:1/_x"', 'curl "telnet://$POC_HOST:23"',
 'nc "$POC_HOST" 80', 'socat - TCP:h:80',
]]

print("== read-only scripts run by themselves ==")
for n, (lang, script) in enumerate(GOOD):
    why = why_not(lang, script)
    ck(f"{lang} #{n}: {script.splitlines()[-1][:60]}", why is None, why)

print("\n== everything else waits for a person, with a reason ==")
for lang, script in BAD:
    why = why_not(lang, script)
    ck(f"{lang}: {script.strip().splitlines()[-1][:70]!r}", bool(why), "PASSED")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
