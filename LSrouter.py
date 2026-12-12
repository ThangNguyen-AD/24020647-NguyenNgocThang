####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################

import heapq
import json
from packet import Packet
from router import Router


class LSrouter(Router):
    """Link state routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.seq_num = 0
        self.neighbors = {}
        self.lsdb = {self.addr: {"seq": self.seq_num, "links": {}}}
        self.forwarding_table = {}

    def _build_own_links(self):
        links = {}
        for info in self.neighbors.values():
            n_addr = info["addr"]
            cost = info["cost"]
            if n_addr not in links or cost < links[n_addr]:
                links[n_addr] = cost
        return links

    def _recompute_forwarding_table(self):
        """Run Dijkstra's algorithm on the LSDB to rebuild the forwarding table."""
        graph = {}
        for node, entry in self.lsdb.items():
            graph.setdefault(node, {})
            for nbr, cost in entry["links"].items():
                graph[node][nbr] = cost
                graph.setdefault(nbr, {})

        dist = {self.addr: 0}
        first_hop = {}
        pq = [(0, self.addr)]

        while pq:
            d, u = heapq.heappop(pq)
            if d > dist.get(u, float("inf")):
                continue

            for v, weight in graph.get(u, {}).items():
                if v in self.lsdb and u not in self.lsdb[v]["links"]:
                    continue

                new_dist = d + weight
                if new_dist < dist.get(v, float("inf")):
                    dist[v] = new_dist
                    first_hop[v] = v if u == self.addr else first_hop[u]
                    heapq.heappush(pq, (new_dist, v))

        addr_to_port = {}
        addr_to_cost = {}
        for port, info in self.neighbors.items():
            n_addr = info["addr"]
            cost = info["cost"]
            if n_addr not in addr_to_cost or cost < addr_to_cost[n_addr]:
                addr_to_cost[n_addr] = cost
                addr_to_port[n_addr] = port

        new_ft = {}
        for dest, hop_addr in first_hop.items():
            if hop_addr in addr_to_port:
                new_ft[dest] = addr_to_port[hop_addr]

        self.forwarding_table = new_ft

    def _flood_lsp(self, origin_addr, seq_num, links, exclude_port=None):
        """Broadcast a Link State Packet to all neighbors except exclude_port."""
        payload = json.dumps({
            "origin": origin_addr,
            "seq": seq_num,
            "links": links,
        })
        for port, info in self.neighbors.items():
            if port == exclude_port:
                continue
            pkt = Packet(
                kind=Packet.ROUTING,
                src_addr=self.addr,
                dst_addr=info["addr"],
                content=payload,
            )
            self.send(port, pkt)

    def _update_own_ls_and_broadcast(self):
        """Increment sequence number, update own LSDB entry, recompute & flood."""
        self.seq_num += 1
        own_links = self._build_own_links()
        self.lsdb[self.addr] = {"seq": self.seq_num, "links": own_links}
        self._recompute_forwarding_table()
        self._flood_lsp(self.addr, self.seq_num, own_links)

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        else:
            if port not in self.neighbors:
                return

            data = json.loads(packet.content)
            origin = data["origin"]
            seq = data["seq"]
            links = data["links"]

            if origin == self.addr:
                return

            current_entry = self.lsdb.get(origin)
            if current_entry is None or seq > current_entry["seq"]:
                old_links = current_entry["links"] if current_entry else None
                self.lsdb[origin] = {"seq": seq, "links": links}

                if old_links != links:
                    self._recompute_forwarding_table()

                self._flood_lsp(origin, seq, links, exclude_port=port)

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.neighbors[port] = {"addr": endpoint, "cost": cost}
        self._update_own_ls_and_broadcast()

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port in self.neighbors:
            del self.neighbors[port]
            self._update_own_ls_and_broadcast()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self.seq_num += 1
            own_links = self._build_own_links()
            self.lsdb[self.addr] = {"seq": self.seq_num, "links": own_links}
            self._flood_lsp(self.addr, self.seq_num, own_links)

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        ft_str = ", ".join(
            f"{dst}->p{p}" for dst, p in sorted(self.forwarding_table.items())
        )
        return f"LSrouter({self.addr}, seq={self.seq_num}) -> [{ft_str}]"