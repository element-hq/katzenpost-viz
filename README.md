# katzenpost-viz

A live picture of a local [Katzenpost](https://github.com/katzenpost/katzenpost) mixnet (the
docker `fastnet` rig), drawn from the nodes' own debug logs.

    ./viz.py path/to/katzenpost/docker/fastnet [port]     # then open http://127.0.0.1:8470
    ./viz.py --selftest                                   # checks the log parsing

Python 3 standard library only. Every node logs each packet it takes in, holds and sends on (the
rig's configs log at DEBUG), and the script tails those logs, so nothing is added to the nodes.

A dot is one Sphinx packet: it sits in a node for as long as the node holds it and then flies to
the next. Packet numbers are local to a node, so a packet can be followed through one node and no
further (which is the point of a mixnet); the colour is what the node holding it knows (its own
decoy loop, a client's packet at the gateway, a service's reply, or just something to forward).

Also drawn:

- packets dropped for being held past their deadline (a loaded machine does this);
- Pigeonhole boxes between the courier and the replicas;
- the cover traffic on those links, faintly. Decoys are counted, not logged, so the counts are
  read once a second from each node's Prometheus endpoint (through `docker exec`);
- nodes calling the directory authorities.

The speed buttons slow the picture down (holds are about 20ms on fastnet); slowed, it falls behind
and jumps to the present every few seconds. A hop's flight is drawn over 400ms whatever the speed,
the real one being instant.

With no page open the script neither parses packets nor polls the metrics.

## Licence

[Apache-2.0](LICENSE).
