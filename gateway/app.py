#!/usr/bin/env python3
# ZRC gateway - Developed by acidvegas in Python (https://github.com/acidvegas)
# app.py

'''
Bridges the gateway node's USB serial to a web UI, an IRC server for laptop clients,
signed remote admin commands, and firmware pushes.
'''

import asyncio
import glob
import json
import struct
import time

from pathlib import Path

try:
	import serial
except ImportError:
	raise ImportError('missing pyserial library (pip install pyserial)')

try:
	from cryptography.hazmat.primitives import serialization
except ImportError:
	raise ImportError('missing cryptography library (pip install cryptography)')

from irc import Bridge


ROOT      = Path(__file__).resolve().parent.parent
INDEX     = Path(__file__).resolve().parent / 'index.html'
OTA_FILE  = ROOT / 'dist' / 'zrc-node-ota.bin'
ADMIN_KEY = ROOT / 'keys' / 'zrc-test-admin-ed25519.pem'
CHUNK     = 64
clients   = set()
history   = []
state     = {'nodes': {}, 'peers': {}, 'stats': {}, 'acks': None, 'pushing': False, 'admin_counter': 0, 'rollout': None}

CANARY_OK_S   = 90    # the canary must run the new version this long without a bad reset before release
ROLLOUT_MAX_S = 600   # give up (keep the update held back) if the canary is not healthy by then
PRES_TTL      = 900   # a node beyond our neighbours stays in the user list this long after its last presence frame (every ~5 min within 4 hops)
PRES_TTL_FAR  = 2100  # ... or this long when it is farther (its presence reaches us only every ~30 min)
BAD_RESETS    = ('crash', 'wdt', 'lockup', 'brownout')


class GatewayPort(serial.Serial):
	'''Serial port to the gateway node that survives the gateway rebooting (its USB device goes away and comes back).'''

	reopened = False

	def readline(self) -> bytes:
		'''Read one line. If the gateway went away, wait for it to come back and return an empty line.'''

		try:
			return super().readline()
		except (serial.SerialException, OSError):
			self.reopen()
			return b''

	def reopen(self):
		'''Close the dead port and retry opening the same device path every second until it works.'''

		self.close()
		while True:
			time.sleep(1)
			try:
				self.open()
			except (serial.SerialException, OSError):
				continue
			self.reopened = True
			return

	def write(self, data: bytes) -> int:
		'''Write, dropping the data while the gateway is away (the reader reopens the port).

		:param data: bytes to send
		'''

		try:
			return super().write(data)
		except (serial.SerialException, OSError):
			return 0


def admin_send(port: serial.Serial, target: str, cmd: str):
	'''Sign an admin command with the operator key and have the gateway flood it.

	:param port: open gateway serial port
	:param target: 'all' or a 16 hex digit node id
	:param cmd: command text, e.g. 'stat', 'relayk 2', 'drop <id>,<id>', 'txpwr -20'
	'''

	if target == 'local':   # the gateway's own console is trusted, no signature needed
		port.write(f'do {cmd}'.encode() + b'\r\n')
		return
	key     = serialization.load_pem_private_key(ADMIN_KEY.read_bytes(), None)
	target  = b'\xff' * 8 if target == 'all' else bytes.fromhex(target)
	counter = max(int(time.time()), state['admin_counter'] + 1)
	state['admin_counter'] = counter
	body    = struct.pack('<I', counter)
	sig     = key.sign(b'ZRCADM' + target + body + cmd.encode())
	port.write(b'admin ' + (target + body + sig + cmd.encode()).hex().encode() + b'\r\n')


async def broadcast(event: dict):
	'''Send an event to every connected browser and keep it in history.

	:param event: parsed gateway event
	'''

	if event.get('t') == 'nbrs':
		state['nodes'] = {event['self']: roster(event['list'])}
		event = {'t': 'nodes', 'nodes': state['nodes']}
	elif event.get('t') == 'pres':
		state['peers'][event.get('id', '')] = dict(event, seen=time.time())
		return
	elif event.get('t') == 'stat':
		# nodes answer in several short parts ("nick k=v ..."): merge them per node
		nick, *pairs = event.get('text', '').split(' ')
		prev = state['stats'].get(nick, {}).get('text', nick).split(' ')[1:]
		merged = dict(kv.split('=', 1) for kv in prev + pairs if '=' in kv)
		text = ' '.join([nick] + [f'{k}={v}' for k, v in merged.items()])
		state['stats'][nick] = {'text': text, 'hops': event.get('hops', 0), 'at': time.time()}
		event = {'t': 'stats', 'stats': state['stats']}
	else:
		history.append(event)
		del history[:-200]

	for queue in list(clients):
		queue.put_nowait(event)


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, port: serial.Serial):
	'''Serve one HTTP request: the page, the event stream, or a send command.

	:param reader: client stream reader
	:param writer: client stream writer
	:param port: open gateway serial port
	'''

	request = await reader.readline()
	headers = {}
	while (line := await reader.readline()) not in (b'\r\n', b''):
		key, _, value = line.decode().partition(':')
		headers[key.strip().lower()] = value.strip()

	method, path, _ = request.decode().split(' ', 2)

	if method == 'GET' and path == '/':
		body = INDEX.read_bytes()
		writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)

	elif method == 'GET' and path == '/events':
		queue = asyncio.Queue()
		clients.add(queue)
		writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n')
		for event in history + [{'t': 'nodes', 'nodes': state['nodes']}, {'t': 'stats', 'stats': state['stats']}]:
			writer.write(f'data: {json.dumps(event)}\n\n'.encode())
		try:
			while True:
				writer.write(f'data: {json.dumps(await queue.get())}\n\n'.encode())
				await writer.drain()
		except ConnectionError:
			pass
		finally:
			clients.discard(queue)

	elif method == 'POST' and path == '/ota':
		body  = await reader.readexactly(int(headers.get('content-length', 0)))
		image = body or (OTA_FILE.read_bytes() if OTA_FILE.exists() else b'')
		if state['pushing'] or not image:
			writer.write(b'HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n')
		else:
			asyncio.create_task(ota_push(port, image))
			writer.write(b'HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n')

	elif method == 'POST' and path == '/send':
		data = json.loads(await reader.readexactly(int(headers.get('content-length', 0))))
		text = ' '.join(data.get('text', '').split())[:120]
		if data.get('ping'):
			line = 'ping'
		elif data.get('chan', '')[:1] == '#' and ' ' not in data['chan']:
			line = f'irc PRIVMSG {data["chan"][:40]} :{text}'
		else:
			line = 'msg ' + text
		port.write(line.encode() + b'\r\n')
		writer.write(b'HTTP/1.1 204 No Content\r\n\r\n')

	elif method == 'POST' and path == '/admin':
		data = json.loads(await reader.readexactly(int(headers.get('content-length', 0))))
		for target, cmd in data.get('cmds', [[data.get('target', 'all'), data.get('cmd', '')]]):
			admin_send(port, target, cmd)
			await asyncio.sleep(0.4)
		writer.write(b'HTTP/1.1 204 No Content\r\n\r\n')

	else:
		writer.write(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n')

	await writer.drain()
	writer.close()


async def main(device: str, host: str, http_port: int, irc_port: int):
	'''Open the gateway serial port, pump its events, and serve the web UI and the IRC server.

	:param device: serial device path
	:param host: bind address
	:param http_port: HTTP port
	:param irc_port: IRC port
	'''

	state['acks'] = asyncio.Queue()
	port   = GatewayPort(device, 115_200, timeout=1)
	bridge = Bridge(lambda line: port.write(f'irc {line}'.encode(errors='replace')[:400] + b'\r\n'))
	server = await asyncio.start_server(lambda r, w: handle(r, w, port), host, http_port)
	ircd   = await asyncio.start_server(bridge.handle, host, irc_port)
	print(f'gateway {device} -> http://{host}:{http_port} irc://{host}:{irc_port}')
	port.write(b'info\r\n')
	asyncio.get_running_loop().call_later(3, rejoin, port)

	async with server, ircd:
		while True:
			line = await asyncio.to_thread(port.readline)
			if port.reopened:   # the gateway rebooted: ask who it is and have the mesh announce itself again
				port.reopened = False
				print('gateway reconnected')
				port.write(b'info\r\n')
				asyncio.get_running_loop().call_later(3, rejoin, port)
			text = line.decode(errors='replace').strip()
			text = text[text.find('{"t"'):] if '{"t"' in text else '' # the console echo of a command can run into the next event line
			if text:
				try:
					event = json.loads(text)
				except json.JSONDecodeError:
					continue
				if event.get('t') in ('ota_ack', 'ota_nak'):
					state['acks'].put_nowait(event)
					continue
				if event.get('t') == 'irc':
					bridge.on_mesh_line(event.get('from', ''), event.get('line', ''))
				elif event.get('t') == 'pres' and 'chans' in event:   # older firmware sends presence without channels
					bridge.on_presence(event.get('id', ''), event.get('nick', ''), [ch for ch in event.get('chans', '').split(',') if ch])
				elif event.get('t') == 'sent':
					bridge.on_local_line(state.get('gwid', '0' * 16), event.get('line', ''))
				elif event.get('t') == 'dm_fail':
					bridge.on_dm_fail(event.get('from', ''), event.get('to', ''))
				elif event.get('t') == 'info':
					state['gwid'] = event.get('id')
				elif event.get('t') == 'nbrs':
					if not state.get('gwid'):
						port.write(b'info\r\n')   # the request sent at startup can be lost while the port settles
					await rollout_check(port, event.get('list', []))
				elif event.get('t') == 'ota_ready':
					await rollout_start(port, event.get('ver', ''))
				await broadcast(event)


async def ota_push(port: serial.Serial, image: bytes):
	'''Upload a signed node image to the gateway, one acked 64-byte line at a time. The gateway then spreads it over the mesh.

	:param port: open gateway serial port
	:param image: MCUboot-signed node image
	'''

	state['pushing'] = True
	try:
		total = (len(image) + CHUNK - 1) // CHUNK
		lines = ['ota_begin'] + ['ota_data ' + image[i * CHUNK:(i + 1) * CHUNK].hex() for i in range(total)]
		for attempt in range(3):
			while not port.is_open:   # the gateway is rebooting: start the pass once it is back
				await asyncio.sleep(1)
			if await ota_upload(port, lines, total, len(image)):
				port.write(b'ota_end\r\n')
				return
			await broadcast({'t': 'ota_push', 'pct': 0, 'size': len(image), 'retry': attempt + 1})
		raise RuntimeError('gateway kept losing lines')
	except RuntimeError as e:
		await broadcast({'t': 'ota_bad', 'ver': '', 'error': str(e)})
	finally:
		state['pushing'] = False


async def ota_upload(port: serial.Serial, lines: list, total: int, size: int) -> bool:
	'''One upload pass. Every ack carries the gateway's write offset: a lost ack is tolerated,
	a lost line shows up as a wrong offset and fails the pass.

	:param port: open gateway serial port
	:param lines: ota_begin followed by the ota_data lines
	:param total: number of data chunks
	:param size: image size in bytes
	'''

	while not state['acks'].empty():
		state['acks'].get_nowait()
	last   = -1
	misses = 0
	await broadcast({'t': 'ota_push', 'pct': 0, 'size': size})

	for n, line in enumerate(lines):
		port.write(line.encode() + b'\r\n')
		try:
			ack = await asyncio.wait_for(state['acks'].get(), 1.5)
			while ack['t'] == 'ota_ack' and ack.get('off', 0) < n * CHUNK: # a late ack for an earlier line
				ack = await asyncio.wait_for(state['acks'].get(), 1.5)
		except asyncio.TimeoutError:
			misses += 1
			if misses > 5:   # not one ack in a row: the gateway rebooted or lost track, start the pass over
				return False
			continue
		if ack['t'] == 'ota_nak' or ack.get('off') != n * CHUNK:
			return False
		misses = 0
		pct = n * 100 // total
		if pct // 10 != last // 10:
			last = pct
			await broadcast({'t': 'ota_push', 'pct': pct, 'size': size})
	return True


def rejoin(port: serial.Serial):
	'''Ask every node (and the gateway) to announce its channels again, so NAMES is right after a restart.

	:param port: open gateway serial port
	'''

	admin_send(port, 'local', 'rejoin')
	admin_send(port, 'all', 'rejoin')


async def rollout_check(port: serial.Serial, nbrs: list):
	'''Watch the canary after a staged update: release once it has run the new version healthily, hold if it fails.

	:param port: open gateway serial port
	:param nbrs: the gateway's current neighbour list
	'''

	ro = state['rollout']
	if not ro or ro['phase'] != 'canary':
		return
	now    = time.time()
	canary = next((n for n in nbrs if n.get('id') == ro['id']), None)
	if canary and canary.get('r') in BAD_RESETS and canary.get('v') == ro['ver']:
		ro['phase'] = 'held'
		await broadcast({'t': 'rollout', 'phase': 'held', 'ver': ro['ver'], 'nick': ro['nick'], 'why': f'canary reset: {canary["r"]}'})
	elif canary and canary.get('v') == ro['ver']:
		ro.setdefault('ok_since', now)
		if now - ro['ok_since'] >= CANARY_OK_S:
			port.write(b'ota_release\r\n')
			ro['phase'] = 'released'
			await broadcast({'t': 'rollout', 'phase': 'released', 'ver': ro['ver'], 'nick': ro['nick']})
	elif now - ro['started'] > ROLLOUT_MAX_S:
		ro['phase'] = 'held'
		await broadcast({'t': 'rollout', 'phase': 'held', 'ver': ro['ver'], 'nick': ro['nick'], 'why': 'canary never came back healthy'})


async def rollout_start(port: serial.Serial, ver: str):
	'''After the gateway takes a new image, let one well-connected node try it first.

	:param port: open gateway serial port
	:param ver: version the gateway now offers
	'''

	nbrs = [n for n in (list(state['nodes'].values())[0] if state['nodes'] else []) if 'hops' not in n]   # direct neighbours only
	if not nbrs:   # nobody to try it on: keep it held back until an operator names a canary or releases it
		state['rollout'] = {'ver': ver, 'phase': 'held', 'id': None, 'nick': None, 'started': time.time()}
		await broadcast({'t': 'rollout', 'phase': 'held', 'ver': ver, 'nick': None, 'why': 'no neighbour to try it on first'})
		return
	canary = max(nbrs, key=lambda n: n.get('q', 0))
	port.write(f'ota_canary {canary["id"]}\r\n'.encode())
	state['rollout'] = {'ver': ver, 'phase': 'canary', 'id': canary['id'], 'nick': canary['nick'], 'started': time.time()}
	await broadcast({'t': 'rollout', 'phase': 'canary', 'ver': ver, 'nick': canary['nick']})


def roster(nbrs: list) -> list:
	'''Direct neighbours plus every node heard announcing itself (T_PRES) in the last PRES_TTL seconds.

	:param nbrs: the gateway's current neighbour list
	'''

	now = time.time()
	for node_id in [k for k, p in state['peers'].items() if now - p['seen'] > (PRES_TTL if p['hops'] <= 4 else PRES_TTL_FAR)]:
		del state['peers'][node_id]
	near = {n.get('id') for n in nbrs}
	far  = [{'nick': p['nick'], 'id': p['id'], 'hops': p['hops'], 'q': 0, 'v': p['v'], 'dl': -1, 'b': p['b'], 'r': p['r'], 'safe': p['safe']} for p in state['peers'].values() if p['id'] not in near]
	return nbrs + sorted(far, key=lambda p: (p['hops'], p['nick']))



if __name__ == '__main__':
	import argparse

	parser = argparse.ArgumentParser(description='ZRC gateway: web UI, IRC server, admin and OTA')
	parser.add_argument('-d', '--device', help='gateway serial device (default: first XIAO found)')
	parser.add_argument('-H', '--host', default='0.0.0.0', help='HTTP bind address')
	parser.add_argument('-p', '--port', type=int, default=8080, help='HTTP port')
	parser.add_argument('-i', '--irc-port', type=int, default=6667, help='IRC port')
	args = parser.parse_args()

	device = args.device or next(iter(sorted(glob.glob('/dev/serial/by-id/*') + glob.glob('/dev/ttyACM*'))), None)
	if not device:
		raise SystemExit('no gateway serial device found')

	asyncio.run(main(device, args.host, args.port, args.irc_port))
