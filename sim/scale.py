#!/usr/bin/env python3
# ZRC scale simulator - Developed by acidvegas in Python (https://github.com/acidvegas)
# scale.py

'''
Discrete-event model of a whole ZRC mesh running the current firmware, to answer "does it scale".

Radio model: random placement, lossy links near the edge of range, real airtime, half duplex,
unslotted CSMA; a frame too weak to decode still interferes out to INTERFERE x its range, and of
two overlapping frames a receiver keeps one that is CAPTURE_DB stronger (else loses both).
Links depend on each sender's own power, so they can be one-way. Plus what the firmware does today:

  - every node sends a HELLO (1 frame) every 3 s
  - every node floods a signed presence (2 6LoWPAN fragments) every PRES_S seconds, PRES_TTL hops,
    with every PRES_WIDE-th one going mesh-wide
  - users chat: lines (1 frame) to #local (4 hops) or #wide (15 hops), each followed by its
    signature in a frame of its own, which a relay only passes on if it passed on the line
    (one that arrives before its line is held until the line comes through)
  - users send encrypted DMs (1 frame) that only nodes no farther from the destination relay
  - a datagram counts as received only if all its fragments arrive from the same sender
  - relays wait 0..wait ms, skip their repeat after hearing k copies, and rate-limit
    wide traffic per origin (burst 6, then one per 5 s)
  - every signed line or presence a node takes in costs 39 ms of CPU to verify
  - with --adapt, a node hearing many neighbours beacons and relays more slowly (x1..x8) and skips
    its relay after 2 copies from 48 heard; with --power it also turns its transmit power down
    while hearing more than POWER_HIGH nodes (and up below POWER_LOW)

It reports, per scenario: delivery of #local lines, #wide lines, DMs and presence (floods are
measured over the nodes inside their hop limit: within 3 hops for #local, 10 for the rest),
how busy the air is around the average node, and how much CPU the busiest node spends
checking signatures.
'''

import heapq
import math
import random
import statistics


BYTE_US     = 32       # 250 kbit/s
PHY_BYTES   = 6        # preamble, SFD, length
BACKOFF_MS  = 0.32
CSMA_TRIES  = 4
FRAG_GAP_MS = 0.6      # between two fragments of one datagram
HELLO_MS    = 3000
LOCAL_TTL   = 4
WIDE_TTL    = 15
VERIFY_MS   = 39       # measured on the nRF52840 (bench)
RATE_BURST  = 6
RATE_EVERY  = 5000
INTERFERE   = 2.5      # a frame too weak to decode still counts as interference out to this multiple of its range
CAPTURE_DB  = 3        # of two overlapping frames, a receiver keeps one that is this much stronger
POWER_DBM   = [8, 4, 0, -4, -8, -12, -16, -20]   # nRF52840 transmit power steps
PATH_LOSS_N = 3.0      # indoor path-loss exponent: range scales as 10^(dB / (10 n))
POWER_HIGH  = 32       # power control: step down while hearing more than this many nodes
POWER_LOW   = 12       # step up while hearing fewer

# On-air frame sizes in bytes (MAC + 6LoWPAN headers included), per datagram kind
FRAMES = {
	'hello': [77],
	'pres' : [127, 45],
	'chat' : [92],         # packed line, typical length
	'sig'  : [107],        # the line's signature
	'dm'   : [112],        # short DM, sender's key left out (the receiver knows it)
}


def airtime(size: int) -> float:
	'''Milliseconds a frame of size bytes occupies the air.

	:param size: MAC frame bytes
	'''

	return (size + PHY_BYTES) * BYTE_US / 1000


class Mesh:
	'''A random network running the ZRC protocol.'''

	def __init__(self, n: int, degree: float, seed: int, cfg: dict):
		'''Place the nodes and build the links.

		:param n: number of nodes
		:param degree: wanted average number of neighbours
		:param seed: random seed
		:param cfg: protocol settings (k, wait, pres_s, pres_ttl, chat_s, dm_s, wide_share)
		'''

		self.rng    = random.Random(seed)
		self.n      = n
		self.cfg    = cfg
		side        = math.sqrt(n * math.pi * 0.85 ** 2 / degree)
		self.pos    = [(self.rng.uniform(0, side), self.rng.uniform(0, side)) for _ in range(n)]
		self.range  = [1.0] * n
		self.grid   = {}
		for i, (x, y) in enumerate(self.pos):
			self.grid.setdefault((int(x), int(y)), []).append(i)
		if cfg.get('power'):
			self.power_control()
		self.links, self.interf = self.build_links()
		self.events = []
		self.seq    = 0
		self.tx_end = [0.0] * n
		self.rx     = [[] for _ in range(n)]
		self.busy_ms = [0.0] * n       # air time each node heard (or sent)
		self.cpu_ms  = [0.0] * n       # signature checks
		self.dist_cache = {}
		# crowd scaling: a node that hears many neighbours beacons and relays more slowly (x1..x8, over 12..96 heard),
		# and from 48 heard on skips its relay after 2 copies instead of k
		heard      = self.heard_counts()
		self.crowd = [max(1.0, min(h, 96) / 12) if cfg.get('adapt') else 1.0 for h in heard]
		self.k     = [min(cfg['k'], 2) if c >= 4 and cfg['k'] else cfg['k'] for c in self.crowd]

	def bfs(self, src: int) -> list:
		'''Hop distance from src to every node (None when unreachable), cached.

		:param src: source node
		'''

		if src in self.dist_cache:
			return self.dist_cache[src]
		hops = [None] * self.n
		hops[src] = 0
		queue = [src]
		for node in queue:
			for nb, p, _ in self.links[node]:
				if hops[nb] is None and p > 0.5:   # routing distance follows solid links
					hops[nb] = hops[node] + 1
					queue.append(nb)
		self.dist_cache[src] = hops
		return hops

	def around(self, i: int):
		'''Nodes within interference distance (INTERFERE x full range) of node i (grid cells of 1 range unit).

		:param i: node
		'''

		x, y = self.pos[i]
		for dx in (-3, -2, -1, 0, 1, 2, 3):
			for dy in (-3, -2, -1, 0, 1, 2, 3):
				for j in self.grid.get((int(x) + dx, int(y) + dy), []):
					if j != i:
						yield j, math.dist(self.pos[i], self.pos[j])

	def build_links(self) -> tuple:
		'''Per transmitter: the nodes that decode it (with delivery probability: certain inside 70% of its
		range, fading to the edge), and the nodes it only interferes with (out to INTERFERE x its range).'''

		links, interf = [[] for _ in range(self.n)], [[] for _ in range(self.n)]
		for i in range(self.n):
			r = self.range[i]
			for j, d in self.around(i):
				margin = 10 * PATH_LOSS_N * math.log10(r / max(d, 1e-3))   # dB above the receiver's sensitivity
				if d < r:
					links[i].append((j, 0.95 if d < 0.7 * r else 0.95 * (r - d) / (0.3 * r), margin))
				elif d < INTERFERE * r:
					interf[i].append((j, margin))
		return links, interf

	def heard_counts(self) -> list:
		'''How many transmitters each node can decode (what its crowd counter sees).'''

		heard = [0] * self.n
		for i in range(self.n):
			for j, d in self.around(i):
				if d < self.range[i]:
					heard[j] += 1
		return heard

	def power_control(self):
		'''What every node's power settles to: step down while hearing more than POWER_HIGH, up while fewer than
		POWER_LOW, and never more than one step below the loudest neighbour it hears.'''

		step = [0] * self.n
		for _ in range(len(POWER_DBM) * 2):
			heard   = self.heard_counts()
			changed = False
			for i in range(self.n):
				if heard[i] > self.cfg.get('phigh', POWER_HIGH) and step[i] < len(POWER_DBM) - 1:
					step[i] += 1
					changed = True
				elif heard[i] < self.cfg.get('plow', POWER_LOW) and step[i] > 0:
					step[i] -= 1
					changed = True
			# never more than one step quieter than a neighbour we hear: keeps links two-way (as the firmware)
			rng_now = [10 ** ((POWER_DBM[s] - POWER_DBM[0]) / (10 * PATH_LOSS_N)) for s in step]
			new     = list(step)
			for j in range(self.n):
				for i, d in self.around(j):
					if d < rng_now[i] and new[j] > step[i] + 1:
						new[j]  = step[i] + 1
						changed = True
			step = new
			self.range = [10 ** ((POWER_DBM[s] - POWER_DBM[0]) / (10 * PATH_LOSS_N)) for s in step]
			if not changed:
				break

	def collide(self, node: int, entry: list, t: float):
		'''A new frame reaches node while others are still arriving: each survives only if it is
		CAPTURE_DB stronger than the other.

		:param node: receiver
		:param entry: [end, payload, ok, margin] of the new frame
		:param t: now
		'''

		for other in self.rx[node]:
			if other[0] > t:
				if other[3] - entry[3] < CAPTURE_DB:
					other[2] = False
				if entry[3] - other[3] < CAPTURE_DB:
					entry[2] = False

	def push(self, t: float, kind: str, *args):
		'''Schedule an event.

		:param t: time in ms
		:param kind: event name
		'''

		self.seq += 1
		heapq.heappush(self.events, (t, self.seq, kind, args))

	def run(self, horizon_ms: float) -> dict:
		'''Run the traffic mix for horizon_ms and measure it.

		:param horizon_ms: simulated time
		'''

		cfg, rng = self.cfg, self.rng
		dgrams   = []          # dict per datagram: kind, origin, ttl, dst, chan, t0, line (sig: its line)
		passed   = set()       # (node, line dgram) the node relayed
		early    = {}          # (node, line dgram) -> (sig dgram, ttl): signature that came before its line
		got      = {}          # (node, dgram) -> first arrival time
		frags    = {}          # (node, dgram, sender) -> fragments received
		pending  = {}          # (node, dgram) -> [copies, ttl, dist]
		rate     = {}          # (relay, origin) -> GCRA theoretical arrival time

		def new_dgram(t: float, kind: str, origin: int, ttl: int, dst: int = None, line: int = None):
			dgrams.append({'kind': kind, 'origin': origin, 'ttl': ttl, 'dst': dst, 't0': t, 'line': line})
			did = len(dgrams) - 1
			got[(origin, did)] = t
			dist = self.bfs(dst)[origin] if kind == 'dm' else None
			self.push(t, 'send', origin, did, ttl, dist, 0, 0)

		# background and user traffic, each node with its own random phase
		for node in range(self.n):
			self.push(rng.uniform(0, HELLO_MS), 'hello', node)
			self.push(rng.uniform(0, cfg['pres_s'] * 1000), 'pres', node)
			if cfg['chat_s']:
				self.push(rng.expovariate(1 / (cfg['chat_s'] * 1000)), 'chat', node)
			if cfg['dm_s']:
				self.push(rng.expovariate(1 / (cfg['dm_s'] * 1000)), 'dm', node)

		while self.events:
			t, _, kind, args = heapq.heappop(self.events)
			if t > horizon_ms:
				break

			if kind == 'hello':
				node = args[0]
				self.push(t, 'send', node, None, 1, None, 0, 0)
				self.push(t + HELLO_MS * self.crowd[node] + rng.uniform(0, 500), 'hello', node)

			elif kind == 'pres':
				node = args[0]
				wide = cfg['pres_wide'] and rng.random() < 1 / cfg['pres_wide']   # every Nth presence goes mesh-wide
				new_dgram(t, 'pres', node, WIDE_TTL if wide else cfg['pres_ttl'])
				self.push(t + cfg['pres_s'] * 1000 + rng.uniform(0, 60_000), 'pres', node)

			elif kind == 'chat':
				node = args[0]
				ttl = WIDE_TTL if rng.random() < cfg['wide_share'] else LOCAL_TTL
				new_dgram(t, 'chat', node, ttl)
				new_dgram(t + 17, 'sig', node, ttl, line=len(dgrams) - 1)   # sent once signed (16 ms)
				self.push(t + rng.expovariate(1 / (cfg['chat_s'] * 1000)), 'chat', node)

			elif kind == 'dm':
				node = args[0]
				hops = self.bfs(node)
				near = [i for i in range(self.n) if hops[i] and hops[i] <= 6]   # people you DM tend to be around
				if near:
					new_dgram(t, 'dm', node, WIDE_TTL, rng.choice(near))
				self.push(t + rng.expovariate(1 / (cfg['dm_s'] * 1000)), 'dm', node)

			elif kind == 'send':
				node, did, ttl, dist, frag, tries = args
				if (self.tx_end[node] > t or any(e[0] > t for e in self.rx[node])) and tries < CSMA_TRIES:
					self.push(t + rng.randint(1, 2 ** (tries + 3) - 1) * BACKOFF_MS, 'send', node, did, ttl, dist, frag, tries + 1)
					continue
				sizes = FRAMES['hello'] if did is None else FRAMES[dgrams[did]['kind']]
				end   = t + airtime(sizes[frag])
				self.tx_end[node] = end
				self.busy_ms[node] += end - t
				for nb, p, margin in self.links[node]:
					entry = [end, (node, did, ttl, dist, frag), rng.random() < p and self.tx_end[nb] <= t, margin]
					self.collide(nb, entry, t)
					self.rx[nb].append(entry)
					self.busy_ms[nb] += end - t
					self.push(end, 'rx', nb, entry)
				for nb, margin in self.interf[node]:   # too far to decode, near enough to garble a weak frame
					entry = [end, None, False, margin]
					self.collide(nb, entry, t)
					self.rx[nb].append(entry)
					self.busy_ms[nb] += end - t
					self.push(end, 'rx', nb, entry)
				if frag + 1 < len(sizes):
					self.push(end + FRAG_GAP_MS, 'send', node, did, ttl, dist, frag + 1, 0)

			elif kind == 'rx':
				node, entry = args
				self.rx[node].remove(entry)
				if not entry[2]:
					continue
				sender, did, ttl, dist, frag = entry[1]
				if did is None or self.tx_end[node] > t - 0.1:
					continue
				parts = frags.setdefault((node, did, sender), set())
				parts.add(frag)
				dg = dgrams[did]
				if len(parts) < len(FRAMES[dg['kind']]):
					continue
				del frags[(node, did, sender)]
				key = (node, did)
				if key in got:
					if key in pending:
						pending[key][0] += 1
					continue
				got[key] = t
				if dg['kind'] in ('pres', 'sig') or dg['dst'] == node:
					self.cpu_ms[node] += VERIFY_MS          # presence and lines are checked, DMs decrypted
				if ttl <= 1 or (dg['kind'] == 'dm' and dg['dst'] == node):
					continue
				if dg['kind'] == 'dm':
					mine = self.bfs(dg['dst'])[node]
					if mine is None or dist is None or mine > dist:
						continue
					dist = mine
				if dg['kind'] == 'sig' and (node, dg['line']) not in passed:
					if (node, dg['line']) not in got:
						early[(node, dg['line'])] = (did, ttl)   # held until its line passes through
					continue
				if ttl > LOCAL_TTL and dg['kind'] != 'sig':   # wide traffic is rate-limited per origin at every relay
					tat = max(rate.get((node, dg['origin']), t), t)
					if tat - t > RATE_EVERY * (RATE_BURST - 1):
						continue
					rate[(node, dg['origin'])] = tat + RATE_EVERY
				pending[key] = [0, ttl - 1, dist]
				if dg['kind'] == 'chat':
					passed.add(key)
					if key in early:
						sdid, sttl = early.pop(key)
						pending[(node, sdid)] = [0, sttl - 1, None]
						self.push(t + rng.uniform(0, cfg['wait'] * self.crowd[node]), 'relay', (node, sdid))
				self.push(t + rng.uniform(0, cfg['wait'] * self.crowd[node]), 'relay', key)

			elif kind == 'relay':
				key = args[0]
				copies, ttl, dist = pending.pop(key)
				if self.k[key[0]] == 0 or copies < self.k[key[0]]:
					self.push(t, 'send', key[0], key[1], ttl, dist, 0, 0)

		return self.measure(dgrams, got, horizon_ms)

	def measure(self, dgrams: list, got: dict, horizon_ms: float) -> dict:
		'''Delivery per traffic kind, air use and CPU load.

		:param dgrams: all datagrams sent
		:param got: (node, dgram) -> arrival time
		:param horizon_ms: simulated time
		'''

		out = {'local': [], 'wide': [], 'dm': [], 'pres': [], 'ver': []}
		for did, dg in enumerate(dgrams):
			if dg['t0'] > horizon_ms - 3000:   # too late to finish spreading
				continue
			if dg['kind'] == 'dm':
				out['dm'].append(1.0 if (dg['dst'], did) in got else 0.0)
				continue
			hops  = self.bfs(dg['origin'])
			reach = min(dg['ttl'] - 1, 10)   # the last ring of a flood is its fuzzy edge: measure inside it
			scope = [i for i in range(self.n) if i != dg['origin'] and hops[i] is not None and hops[i] <= reach]
			if not scope:
				continue
			share = sum((i, did) in got for i in scope) / len(scope)
			if dg['kind'] == 'sig':   # lines that arrived verified, out of those that arrived
				have = [i for i in scope if (i, dg['line']) in got]
				if have:
					out['ver'].append(sum((i, did) in got for i in have) / len(have))
				continue
			out['pres' if dg['kind'] == 'pres' else 'local' if dg['ttl'] == LOCAL_TTL else 'wide'].append(share)
		res = {kind: 100 * statistics.mean(v) if v else float('nan') for kind, v in out.items()}
		res['air']     = 100 * statistics.mean(self.busy_ms) / horizon_ms
		res['air_max'] = 100 * max(self.busy_ms) / horizon_ms
		res['cpu_max'] = 100 * max(self.cpu_ms) / horizon_ms
		return res



if __name__ == '__main__':
	import argparse

	parser = argparse.ArgumentParser(description='ZRC scale simulator')
	parser.add_argument('-n', '--nodes', type=int, nargs='+', default=[100, 300, 1000])
	parser.add_argument('-d', '--degree', type=float, nargs='+', default=[12])
	parser.add_argument('-k', type=int, default=2)
	parser.add_argument('-w', '--wait', type=float, default=300)
	parser.add_argument('--pres-s', type=float, nargs='+', default=[300], help='presence period in seconds')
	parser.add_argument('--pres-ttl', type=int, nargs='+', default=[LOCAL_TTL])
	parser.add_argument('--pres-wide', type=int, default=6, help='every Nth presence floods mesh-wide (0 = never)')
	parser.add_argument('--chat-s', type=float, nargs='+', default=[120], help='seconds between lines per user (0 = none)')
	parser.add_argument('--dm-s', type=float, default=600, help='seconds between DMs per user (0 = none)')
	parser.add_argument('--wide', type=float, default=0.2, help='share of lines sent to #wide')
	parser.add_argument('-t', '--time', type=float, default=40, help='simulated seconds')
	parser.add_argument('-r', '--runs', type=int, default=2)
	parser.add_argument('--adapt', action='store_true', help='crowd scaling of beacon interval and relay wait')
	parser.add_argument('--power', action='store_true', help='crowd-driven transmit power control')
	parser.add_argument('--phigh', type=int, default=POWER_HIGH, help='power control: step down above this many heard')
	parser.add_argument('--plow', type=int, default=POWER_LOW, help='power control: step up below this many heard')
	args = parser.parse_args()

	print(f'{"nodes":>5} {"deg":>3} {"pres_s":>6} {"pttl":>4} {"chat_s":>6} | {"local%":>6} {"wide%":>6} {"dm%":>6} {"pres%":>6} {"ver%":>6} | {"air%":>5} {"airmax":>6} {"cpumax":>6}')
	for n in args.nodes:
		for degree in args.degree:
			for pres_s in args.pres_s:
				for pres_ttl in args.pres_ttl:
					for chat_s in args.chat_s:
						cfg = {'k': args.k, 'wait': args.wait, 'pres_s': pres_s, 'pres_ttl': pres_ttl, 'pres_wide': args.pres_wide, 'chat_s': chat_s, 'dm_s': args.dm_s, 'wide_share': args.wide, 'adapt': args.adapt, 'power': args.power, 'phigh': args.phigh, 'plow': args.plow}
						res = [Mesh(n, degree, seed, cfg).run(args.time * 1000) for seed in range(args.runs)]
						avg = {key: statistics.mean(r[key] for r in res) for key in res[0]}
						print(f'{n:>5} {degree:>3.0f} {pres_s:>6.0f} {pres_ttl:>4} {chat_s:>6.0f} | {avg["local"]:>6.1f} {avg["wide"]:>6.1f} {avg["dm"]:>6.1f} '
						      f'{avg["pres"]:>6.1f} {avg["ver"]:>6.1f} | {avg["air"]:>5.1f} {avg["air_max"]:>6.1f} {avg["cpu_max"]:>6.1f}', flush=True)
