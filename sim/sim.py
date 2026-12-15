#!/usr/bin/env python3
# ZRC mesh simulator - Developed by acidvegas in Python (https://github.com/acidvegas)
# sim.py

'''
Discrete-event simulator of the ZRC flood/relay protocol on an 802.15.4 radio.

Nodes are scattered at random over a square sized for a target average number of
neighbours. A link works for certain inside 70% of the radio range and with falling
probability out to the full range. Every frame takes the air for its real 802.15.4
duration, receivers lose frames that overlap (no capture), radios are half duplex,
and senders use unslotted CSMA (listen, random backoff, up to 4 tries). Every node
also sends its HELLO every 3 s, which is background traffic.

Relaying matches the firmware: a node that hears a new frame waits a random
0..wait ms, counts the copies it hears meanwhile, and skips its own repeat once
it has heard k copies (k = 0 is plain flooding).
'''

import heapq
import math
import random
import statistics


AIRTIME_MS  = 3.8     # ~120 byte frame at 250 kbit/s plus preamble
BACKOFF_MS  = 0.32    # 802.15.4 unit backoff period
CSMA_TRIES  = 4
HELLO_MS    = 3000


class Sim:
	'''One random network and the protocol running on it.'''

	def __init__(self, n: int, degree: float, k: int, wait_ms: float, seed: int):
		'''Build the network.

		:param n: number of nodes
		:param degree: wanted average number of neighbours
		:param k: relay suppression threshold (0 = plain flooding)
		:param wait_ms: relay delay window
		:param seed: random seed
		'''

		self.rng     = random.Random(seed)
		self.n       = n
		self.k       = k
		self.wait_ms = wait_ms
		rng          = 1.0
		side         = math.sqrt(n * math.pi * (0.85 * rng) ** 2 / degree)
		self.pos     = [(self.rng.uniform(0, side), self.rng.uniform(0, side)) for _ in range(n)]
		self.links   = self.build_links(rng)
		self.events  = []
		self.counter = 0
		self.tx_until = [0.0] * n   # node is transmitting until
		self.rx       = [[] for _ in range(n)]  # ongoing receptions: [end, frame, ok]
		self.measure_hops = 99                  # reach is measured over nodes at most this many hops from the source

	def bfs_hops(self, src: int) -> list:
		'''Hop distance from src to every node (None if unreachable).

		:param src: source node
		'''

		hops = [None] * self.n
		hops[src] = 0
		queue = [src]
		for node in queue:
			for nb, _ in self.links[node]:
				if hops[nb] is None:
					hops[nb] = hops[node] + 1
					queue.append(nb)
		return hops

	def build_links(self, rng: float) -> list:
		'''Neighbour lists with a per-link delivery probability.

		:param rng: radio range
		'''

		grid  = {}
		links = [[] for _ in range(self.n)]
		for i, (x, y) in enumerate(self.pos):
			grid.setdefault((int(x // rng), int(y // rng)), []).append(i)
		for i, (x, y) in enumerate(self.pos):
			gx, gy = int(x // rng), int(y // rng)
			for dx in (-1, 0, 1):
				for dy in (-1, 0, 1):
					for j in grid.get((gx + dx, gy + dy), []):
						if j == i:
							continue
						d = math.dist(self.pos[i], self.pos[j])
						if d < 0.7 * rng:
							links[i].append((j, 0.95))
						elif d < rng:
							links[i].append((j, 0.95 * (rng - d) / (0.3 * rng)))
		return links

	def busy(self, node: int, t: float) -> bool:
		'''Whether node hears the channel busy at time t (CSMA clear channel assessment).

		:param node: listening node
		:param t: time in ms
		'''

		return self.tx_until[node] > t or any(end > t for end, _, _ in self.rx[node])

	def push(self, t: float, kind: str, *args):
		'''Schedule an event.

		:param t: time in ms
		:param kind: event name
		'''

		self.counter += 1
		heapq.heappush(self.events, (t, self.counter, kind, args))

	def run(self, src: int, ttl: int, horizon_ms: float = 4000) -> dict:
		'''Flood one message from src with the given TTL and measure it.

		:param src: source node
		:param ttl: hop limit
		:param horizon_ms: how long to simulate
		'''

		res = self.run_load([(500.0, src)], ttl, horizon_ms)
		return res

	def run_load(self, sources: list, ttl: int, horizon_ms: float) -> dict:
		'''Flood several messages (start time, source node) with HELLO background traffic and measure them.

		:param sources: list of (time ms, source node), one per message
		:param ttl: hop limit
		:param horizon_ms: how long to simulate
		'''

		seen     = {}   # (node, msg) -> arrival time
		pending  = {}   # (node, msg) -> [copies heard, ttl to send]
		tx_count = 0
		hello_tx = 0

		for node in range(self.n):
			self.push(self.rng.uniform(0, HELLO_MS), 'hello', node)
		for mid, (t0, src) in enumerate(sources):
			seen[(src, mid)] = t0
			self.push(t0, 'send', src, ('msg', ttl, mid), 0)

		while self.events:
			t, _, kind, args = heapq.heappop(self.events)
			if t > horizon_ms:
				break

			if kind == 'hello':
				node = args[0]
				self.push(t, 'send', node, ('hello', 1, None), 0)
				self.push(t + HELLO_MS + self.rng.uniform(0, 500), 'hello', node)

			elif kind == 'send':
				node, frame, tries = args
				if self.busy(node, t) and tries < CSMA_TRIES:
					self.push(t + self.rng.randint(1, 2 ** (tries + 3) - 1) * BACKOFF_MS, 'send', node, frame, tries + 1)
					continue
				end = t + AIRTIME_MS
				self.tx_until[node] = end
				if frame[0] == 'msg':
					tx_count += 1
				else:
					hello_tx += 1
				for nb, p in self.links[node]:
					entry = [end, frame, self.rng.random() < p and self.tx_until[nb] <= t]
					for other in self.rx[nb]:
						if other[0] > t:      # overlap: both frames are lost
							other[2] = False
							entry[2] = False
					self.rx[nb].append(entry)
					self.push(end, 'rx', nb, entry)

			elif kind == 'rx':
				node, entry = args
				self.rx[node].remove(entry)
				_, frame, ok = entry
				if not ok or frame[0] != 'msg' or self.tx_until[node] > t - AIRTIME_MS:
					continue
				_, hops_left, mid = frame
				key = (node, mid)
				if key not in seen:
					seen[key] = t
					if hops_left > 1:
						pending[key] = [0, hops_left - 1]
						self.push(t + self.rng.uniform(0, self.wait_ms), 'relay', key)
				elif key in pending:
					pending[key][0] += 1

			elif kind == 'relay':
				key = args[0]
				copies, hops_left = pending.pop(key)
				if self.k == 0 or copies < self.k:
					self.push(t, 'send', key[0], ('msg', hops_left, key[1]), 0)

		reach, lat, scope_total, got_total = [], [], 0, 0
		for mid, (t0, src) in enumerate(sources):
			hops  = self.bfs_hops(src)
			scope = [i for i in range(self.n) if hops[i] is not None and hops[i] <= min(ttl, self.measure_hops)]
			got   = [i for i in scope if (i, mid) in seen]
			scope_total += len(scope)
			got_total   += len(got)
			reach.append(len(got) / max(1, len(scope)))
			lat += [seen[(i, mid)] - t0 for i in got if i != src]
		lat.sort()
		return {
			'scope'   : scope_total / len(sources),
			'reach'   : statistics.mean(reach),
			'tx'      : tx_count,
			'tx_per'  : tx_count / max(1, got_total),
			'p90_ms'  : lat[int(0.9 * (len(lat) - 1))] if lat else 0,
			'hello_tx': hello_tx,
		}


if __name__ == '__main__':
	import argparse

	parser = argparse.ArgumentParser(description='ZRC flood/relay simulator')
	parser.add_argument('-n', '--nodes', type=int, nargs='+', default=[100, 500, 1000, 3000])
	parser.add_argument('-d', '--degree', type=float, nargs='+', default=[8, 20], help='average neighbours per node')
	parser.add_argument('-k', type=int, nargs='+', default=[0, 1, 2, 3], help='relay suppression threshold (0 = flood)')
	parser.add_argument('-w', '--wait', type=float, nargs='+', default=[40], help='relay wait window in ms')
	parser.add_argument('-t', '--ttl', type=int, default=15)
	parser.add_argument('-r', '--runs', type=int, default=3)
	parser.add_argument('-m', '--measure', type=int, default=99, help='measure reach only over nodes within this many hops of the source')
	parser.add_argument('-l', '--load', type=float, nargs='+', help='load test: messages per second offered by the whole network')
	args = parser.parse_args()

	if args.load:
		print(f'{"nodes":>6} {"deg":>4} {"k":>2} {"ttl":>3} {"msg/s":>6} {"scope":>6} {"reach%":>7} {"p90 ms":>7}')
		for n in args.nodes:
			for degree in args.degree:
				for k in args.k:
					for rate in args.load:
						res = []
						for seed in range(args.runs):
							sim     = Sim(n, degree, k, args.wait[0], seed)
							sim.measure_hops = args.measure
							count   = max(1, int(rate * 10))
							sources = sorted((500 + sim.rng.uniform(0, 10_000), sim.rng.randrange(n)) for _ in range(count))
							res.append(sim.run_load(sources, args.ttl, 12_000))
						print(f'{n:>6} {degree:>4.0f} {k:>2} {args.ttl:>3} {rate:>6.1f} {statistics.mean(r["scope"] for r in res):>6.0f} '
						      f'{100 * statistics.mean(r["reach"] for r in res):>7.1f} {statistics.mean(r["p90_ms"] for r in res):>7.0f}', flush=True)
		raise SystemExit

	print(f'{"nodes":>6} {"deg":>4} {"k":>2} {"wait":>5} {"scope":>6} {"reach%":>7} {"tx/node":>8} {"p90 ms":>7}')
	for n in args.nodes:
		for degree in args.degree:
			for wait in args.wait:
				for k in args.k:
					res = []
					for seed in range(args.runs):
						sim = Sim(n, degree, k, wait, seed)
						sim.measure_hops = args.measure
						res.append(sim.run(0, args.ttl))
					print(f'{n:>6} {degree:>4.0f} {k:>2} {wait:>5.0f} {statistics.mean(r["scope"] for r in res):>6.0f} '
					      f'{100 * statistics.mean(r["reach"] for r in res):>7.1f} {statistics.mean(r["tx_per"] for r in res):>8.2f} '
					      f'{statistics.mean(r["p90_ms"] for r in res):>7.0f}', flush=True)
