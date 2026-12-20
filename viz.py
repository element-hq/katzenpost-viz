#!/usr/bin/env python3
"""Live picture of the local Katzenpost mixnet (katzenpost/local.sh), from the nodes' own debug logs.

    katzenpost/viz/viz.py [fastnet dir] [port]      # then open http://127.0.0.1:8470
    katzenpost/viz/viz.py --selftest

Every node of the docker mixnet logs each packet it takes in, holds and sends on (Level = DEBUG,
which the Makefile's configs set). This tails those logs and streams the events to index.html.
Packet numbers are local to a node, so a packet can be followed through one node and no further:
the picture shows what each node sees, which is the point of a mixnet.

The courier and the replicas also send each other cover: a command goes out on each of their links
on a Poisson clock, a decoy whenever no real one is waiting. Decoys are counted, not logged, so the
counts are read once a second from each node's Prometheus endpoint (through `docker exec`, as the
endpoints are not published to the host) and drawn faintly: what somebody watching the wire sees.
"""
import glob, json, os, queue, re, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = ("gateway", "mix", "servicenode", "replica", "auth")

lock = threading.Lock()
hexname = {}        # identity key hash (hex) -> node name, learnt from outgoing connections
edges = set()       # (from, to) connections seen
pending = []        # events awaiting the next flush
subscribers = []    # one queue per open page

RULES = [(re.compile(p), k) for p, k in [
    (r"incoming:(\d+): Handing off packet: (\d+)", "in"),
    (r"outgoing:(\d+): Sent packet: (\d+)", "out"),
    (r"decoy: Dispatching packet: (\d+)", "decoy"),
    (r"Handing off newly generated SURB-Reply: (\d+)", "reply"),
    (r"Handing off (decoy response|user destined|service destined) packet: (\d+)", "end"),
    (r"Dropping packet: (\d+)", "drop"),
    (r"incoming:(\d+): Peer: '([0-9a-f]+)'", "peer"),
    (r"incoming:(\d+): New incoming connection", "fresh"),
    (r"outgoing:(\d+): New outgoing connection: \{(\S+) ([0-9a-f]+)", "conn"),
    (r"connector: peer (\S+) \(.*tcp connection established", "pki"),
    (r"Sending message to (?:first|second) replica ID (\d+)", "to_replica"),
    (r"CacheReply called with .* from replica ID: (\d+)", "from_replica"),
    (r"destToNodeID: dest=(\d+) mapped to replica (\S+)", "replica_name"),
    (r"Dispatching command type \S+ to peer &?([0-9a-f]+)", "replicate"),
]]
# A cheap test that skips the nine in ten lines no rule wants, before any regex runs.
WANTED = ("Handing off", "Sent packet", "Dispatching", "Dropping", "Peer: '", "New ", "established",
          "replica ID", "destToNodeID")


class Node:
    """One log file's parser. Connection numbers and packet numbers are per node."""

    def __init__(self, name):
        self.name = name
        self.inc = {}       # incoming connection number -> peer's key hash
        self.out = {}       # outgoing connection number -> peer's name
        self.replicas = {}  # replica ID -> name (the courier's log tells us)

    def line(self, s, live=True):
        """Returns the event a log line stands for, or None. Not live: only learn connections."""
        if not any(w in s for w in WANTED):
            return None
        for rx, kind in RULES:
            m = rx.search(s)
            if m:
                break
        else:
            return None
        g = m.groups()
        if kind == "fresh":
            # A client's connection never logs its peer, and numbers start again with the node.
            self.inc.pop(g[0], None)
        elif kind == "peer":
            self.inc[g[0]] = g[1]
        elif kind == "conn":
            self.out[g[0]] = g[1]
            with lock:
                hexname[g[2]] = g[1]
                edges.add((self.name, g[1]))
        elif kind == "replica_name":
            self.replicas[g[0]] = g[1]
        if not live or kind in ("fresh", "peer", "conn", "replica_name"):
            return None
        # ponytail: time of day only, so playback hiccups once at midnight UTC
        t = (int(s[0:2]) * 3600 + int(s[3:5]) * 60 + int(s[6:8])) * 1000 + int(s[9:12])
        n = self.name
        if kind == "in":
            # Only a gateway takes connections from outside the mixnet: an unknown peer is a client.
            who = hexname.get(self.inc.get(g[0]), "client" if n.startswith("gateway") else "?")
            return [t, "i", n, int(g[1]), who]
        if kind == "out":
            return [t, "o", n, int(g[1]), self.out.get(g[0], "?")]
        if kind == "decoy":
            return [t, "d", n, int(g[0])]
        if kind == "reply":
            return [t, "r", n, int(g[0])]
        if kind == "end":
            return [t, "x", n, int(g[1]), g[0].split()[0]]
        if kind == "drop":      # held past its deadline, which a loaded machine does to a mix
            return [t, "x", n, int(g[0]), "drop"]
        if kind == "pki":
            return [t, "p", n, g[0]]
        if kind in ("to_replica", "from_replica"):
            # ponytail: until the courier has logged a replica's name, guess the Makefile's naming
            r = self.replicas.get(g[0], "replica%d" % (int(g[0]) + 1))
            return [t, "c", n, r] if kind == "to_replica" else [t, "c", r, n]
        if kind == "replicate":
            return [t, "c", n, hexname.get(g[0], "?")]


def logs(root):
    """(node name, log path) for every node of the rig. The courier is drawn as its service node."""
    found = []
    for path in sorted(glob.glob(os.path.join(root, "*", "katzenpost.log")) +
                       glob.glob(os.path.join(root, "*", "courier", "courier.log"))):
        name = os.path.relpath(path, root).split(os.sep)[0]
        if name.startswith(KINDS):
            found.append((name, path))
    return found


def learn(node, lines):
    """Take only the connections from these raw lines: a test on the bytes, far cheaper than line()."""
    for raw in lines:
        if b"Peer: '" in raw or b"New " in raw or b"destToNodeID" in raw:
            node.line(raw.decode("utf-8", "replace"), live=False)


def tail(node, path):
    """Learn the connections from what is already in the log, then follow it for good."""
    pos, buf, live = 0, b"", False
    while True:
        try:
            # Reopened when the rig is rebuilt (`local.sh clean-local` makes new files).
            if os.path.getsize(path) < pos:
                pos, buf = 0, b""
            with open(path, "rb") as f:
                f.seek(pos)
                chunk = f.read(1 << 20)
                pos = f.tell()
        except OSError:
            chunk = b""
        if chunk:
            *lines, buf = (buf + chunk).split(b"\n")
            # A log can hold gigabytes with no newline (a hole of NULs, left where a node went on
            # writing at its old offset after the file was cut short). Read as one line that took
            # gigabytes of memory for good, and made every `docker exec` in cover() a slow fork.
            if len(buf) > 1 << 20:
                buf = b""
            if live and subscribers:
                events = [e for e in (node.line(l.decode("utf-8", "replace")) for l in lines) if e]
                with lock:
                    pending.extend(events)
            else:   # the backlog, or no page is open: parsing every packet for nobody costs CPU
                learn(node, lines)
        # Sleep unless a full chunk says there is more waiting.
        if len(chunk) < 1 << 20:
            if not live:
                live = True
                ready.release()
            time.sleep(0.05 if subscribers else 1)


COVER = ("katzenpost_courier_decoys_sent_total", "katzenpost_replica_outgoing_decoys_sent_total")


def decoys(text):
    """How many decoys a courier or replica says it has sent to replicas, from its metrics page."""
    for line in text.splitlines():
        name, _, value = line.partition(" ")
        if name in COVER:
            return float(value)


def cover(root, names):
    """Once a second, tell every open page how many decoys went down each link since the last look."""
    replicas = [n for n in names if n.startswith("replica")]
    sources = {}    # node -> (container, metrics address)
    try:
        running = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True,
                                 text=True, timeout=10).stdout.split()
    except (OSError, subprocess.SubprocessError):
        running = []
    for path in glob.glob(os.path.join(root, "*", "replica.toml")) + \
            glob.glob(os.path.join(root, "*", "courier", "courier.toml")):
        node = os.path.relpath(path, root).split(os.sep)[0]
        m = re.search(r'MetricsAddress\s*=\s*"([^"]+)"', open(path).read())
        container = next((c for c in running if "-%s-" % node in c), None)
        if m and container and node in names:
            sources[node] = (container, m.group(1))
    if not sources:
        print("no cover traffic will be drawn: found no running container with a metrics address")
        return
    seen, then = {}, time.time()
    while True:
        time.sleep(1)
        if not subscribers:     # no page is open: no `docker exec` per node per second either
            seen, then = {}, time.time()
            continue
        links = []
        for node, (container, address) in sources.items():
            try:
                text = subprocess.run(["docker", "exec", container, "wget", "-qO-", "http://%s/metrics" % address],
                                      capture_output=True, text=True, timeout=5).stdout
            except (OSError, subprocess.SubprocessError):
                continue
            total = decoys(text)
            if total is None:
                continue
            sent, seen[node] = total - seen.get(node, total), total
            peers = [r for r in replicas if r != node]
            # ponytail: the counters are per node, not per link, so a node's decoys are shared out
            # evenly among the replicas it talks to (each link runs at the same rate, LambdaR)
            if sent > 0 and peers:      # a restarted node counts from nought again: skip that look
                links += [[node, r, sent / len(peers)] for r in peers]
        now = time.time()
        msg = json.dumps({"cover": links, "ms": round((now - then) * 1000)}, separators=(",", ":"))
        then = now
        for q in list(subscribers):
            try:
                q.put_nowait(msg)
            except queue.Full:
                pass


def topology(names):
    """Nodes with their kind and, for mixes, their layer: hops from a gateway along the edges."""
    with lock:
        links = sorted(edges)
    layer = {n: 0 for n in names if n.startswith("gateway")}
    frontier = list(layer)
    while frontier:
        nxt = []
        for a, b in links:
            if a in frontier and b.startswith("mix") and b not in layer:
                layer[b] = layer[a] + 1
                nxt.append(b)
        frontier = nxt
    nodes = [{"name": n, "kind": next(k for k in KINDS if n.startswith(k)), "layer": layer.get(n, 1)}
             for n in names]
    return {"nodes": nodes, "edges": links}


def flush(names):
    """Twenty times a second, hand what the tails gathered to every open page."""
    global pending
    last = None
    while True:
        time.sleep(0.05)
        with lock:
            events, pending = pending, []
        topo = topology(names)
        msgs = []
        if topo != last:
            last = topo
            for q in subscribers:
                q.topo = None
        if events:
            msgs.append(json.dumps({"events": events}, separators=(",", ":")))
        for q in list(subscribers):
            try:
                if q.topo is None:      # new page, or the topology changed
                    q.topo = topo
                    q.put_nowait(json.dumps({"topology": topo}))
                for m in msgs:
                    q.put_nowait(m)
            except queue.Full:          # a page that stopped reading: it misses packets
                pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            q = queue.Queue(maxsize=200)
            q.topo = None
            subscribers.append(q)
            try:
                while True:
                    self.wfile.write(b"data: " + q.get().encode() + b"\n\n")
                    self.wfile.flush()
            except OSError:
                pass
            finally:
                subscribers.remove(q)
        elif self.path == "/":
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404)


def selftest():
    hexname.update(aa="mix3")
    gw, mix = Node("gateway1"), Node("mix1")
    assert gw.line("00:00:01.000 DEBU incoming:2: Peer: 'aa' (bb)") is None
    assert gw.line("00:00:01.000 DEBU incoming:3: Peer: 'aa' (bb)") is None
    assert gw.line("00:00:01.200 DEBU incoming:3: New incoming connection") is None
    assert gw.line("00:00:01.500 DEBU incoming:2: Handing off packet: 7") == [1500, "i", "gateway1", 7, "mix3"]
    assert gw.line("00:00:01.500 DEBU incoming:3: Handing off packet: 8") == [1500, "i", "gateway1", 8, "client"]
    assert mix.line("00:00:02.000 DEBU outgoing:1: New outgoing connection: {mix2 ee map[tcp4:[x]]}") is None
    assert hexname["ee"] == "mix2" and ("mix1", "mix2") in edges
    assert mix.line("01:00:00.250 DEBU outgoing:1: Sent packet: 9") == [3600250, "o", "mix1", 9, "mix2"]
    assert mix.line("00:00:00.001 DEBU decoy: Dispatching packet: 4") == [1, "d", "mix1", 4]
    assert mix.line("00:00:00.001 DEBU crypto:0: Handing off decoy response packet: 5") == [1, "x", "mix1", 5, "decoy"]
    assert mix.line("00:00:00.001 DEBU crypto:0: Dispatching packet: 5") is None
    assert mix.line("00:00:00.001 DEBU scheduler: Enqueueing packet: 5 delta-t: 2ms") is None
    assert mix.line("00:00:00.003 DEBU outgoing:1: Dropping packet: 6 (Deadline blown by 2.1ms)") == [3, "x", "mix1", 6, "drop"]
    sn = Node("servicenode1")
    assert sn.line("00:00:00.002 DEBU courier: handleCourierEnvelope: Sending message to first replica ID 1") == [2, "c", "servicenode1", "replica2"]
    assert Node("replica1").line("00:00:00.004 DEBU replica Connector: Dispatching command type *commands.ReplicaWrite to peer &ee") == [4, "c", "replica1", "mix2"]
    assert decoys("# HELP x\nkatzenpost_courier_messages_sent_total 9\nkatzenpost_courier_decoys_sent_total 2.5e+03\n") == 2500
    assert decoys("katzenpost_replica_incoming_decoys_received_total 7\n") is None
    edges.add(("gateway1", "mix1")), edges.add(("mix2", "mix3"))
    layers = {n["name"]: n["layer"] for n in topology(["gateway1", "mix1", "mix2", "mix3"])["nodes"]}
    assert layers == {"gateway1": 0, "mix1": 1, "mix2": 2, "mix3": 3}, layers
    print("ok")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
        sys.exit()
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "src", "docker", "fastnet")
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8470
    found = logs(root)
    if not found:
        sys.exit("no node logs under %s: start the mixnet with katzenpost/local.sh" % root)
    ready = threading.Semaphore(0)
    nodes = {}
    for name, path in found:
        node = nodes.setdefault(name, Node(name))
        threading.Thread(target=tail, args=(node, path), daemon=True).start()
    for _ in found:     # every log's connections are known before any packet is reported
        ready.acquire()
    threading.Thread(target=flush, args=(sorted(nodes),), daemon=True).start()
    threading.Thread(target=cover, args=(root, sorted(nodes)), daemon=True).start()
    print("http://127.0.0.1:%d" % port)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
