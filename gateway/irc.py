#!/usr/bin/env python3
# ZRC IRC bridge - Developed by acidvegas in Python (https://github.com/acidvegas)
# irc.py

'''
A small IRC server (RFC 1459 client side) bridged to the ZRC mesh through the gateway.

Laptop IRC clients (irssi, weechat, HexChat...) connect here. What they say goes out on
the mesh as IRC lines; what the mesh says comes back to them. Mesh users appear as
name!nodeid@zerorelaychat. Two mesh users with the same name are told apart by the last
4 hex digits of their node id (alice|b43f).
'''

import asyncio
import time


SERVER = 'zerorelaychat'
NAMES_TTL = 2100  # a mesh user is listed in a channel for 35 min after it was last heard there (far nodes announce every ~30 min)


class Client:
	'''One connected IRC client.'''

	def __init__(self, writer: asyncio.StreamWriter):
		'''Remember the connection.

		:param writer: client stream writer
		'''

		self.writer = writer
		self.nick   = None
		self.user   = None
		self.chans  = set()

	def send(self, line: str):
		'''Send one line to the client.

		:param line: IRC line without CRLF
		'''

		self.writer.write(line.encode(errors='replace')[:510] + b'\r\n')


class Bridge:
	'''The IRC server and its view of the mesh.'''

	def __init__(self, mesh_send):
		'''Set up empty state.

		:param mesh_send: callable(line) that sends an IRC line out through the gateway
		'''

		self.mesh_send = mesh_send
		self.clients   = set()
		self.members   = {}   # channel -> {mesh nick: last heard}
		self.topics    = {}
		self.ids       = {}   # mesh nick -> node id

	def channel_names(self, chan: str) -> list:
		'''Nicks in a channel: local clients plus mesh users heard there recently.

		:param chan: channel name
		'''

		now   = time.time()
		mesh  = [nick for nick, seen in self.members.get(chan.lower(), {}).items() if now - seen < NAMES_TTL]
		local = [c.nick for c in self.clients if chan.lower() in c.chans]
		return sorted(set(mesh + local), key=str.lower)

	def deliver(self, chan_or_nick: str, line: str, skip: Client = None):
		'''Send a line to local clients in a channel, or to the local client with that nick.

		:param chan_or_nick: target from the IRC line
		:param line: full IRC line
		:param skip: client that should not get it (the sender)
		'''

		for c in list(self.clients):
			if c is skip or not c.nick:
				continue
			if chan_or_nick[:1] == '#' and chan_or_nick.lower() in c.chans:
				c.send(line)
			elif chan_or_nick.lower() == c.nick.lower():
				c.send(line)

	def display_nick(self, nick: str, node_id: str) -> str:
		'''Mesh nick as shown to IRC clients, made unique with the node id when two nodes share a name.

		:param nick: nick from the mesh line
		:param node_id: 16 hex digit node id
		'''

		known = self.ids.setdefault(nick.lower(), node_id)
		local = any(c.nick and c.nick.lower() == nick.lower() for c in self.clients)
		return nick if known == node_id and not local else f'{nick}|{node_id[-4:]}'

	async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
		'''Serve one IRC client connection.

		:param reader: client stream reader
		:param writer: client stream writer
		'''

		client = Client(writer)
		self.clients.add(client)
		try:
			while line := await reader.readline():
				self.on_client_line(client, line.decode(errors='replace').rstrip('\r\n'))
				await writer.drain()
		except (ConnectionError, asyncio.IncompleteReadError):
			pass
		finally:
			self.clients.discard(client)
			if client.nick:
				self.mesh_send(f':{client.nick} QUIT :client closed')
			writer.close()

	def on_client_line(self, c: Client, line: str):
		'''Handle one command from an IRC client.

		:param c: the client
		:param line: IRC line without CRLF
		'''

		if not line.strip():
			return
		head, _, trailing = line.partition(' :')
		parts  = head.split()
		cmd    = parts[0].upper()
		params = parts[1:] + ([trailing] if ' :' in line else [])
		nick   = c.nick or '*'

		if cmd == 'CAP':
			if params[:1] == ['LS']:
				c.send(f':{SERVER} CAP * LS :')
		elif cmd == 'NICK' and params:
			new = params[0][:10]
			if any(o is not c and o.nick and o.nick.lower() == new.lower() for o in self.clients):
				c.send(f':{SERVER} 433 {nick} {new} :Nickname is already in use')
				return
			old, c.nick = c.nick, new
			if old:
				c.send(f':{old}!{c.user}@{SERVER} NICK :{new}')
				self.mesh_send(f':{old} NICK {new}')
			elif c.user:
				self.welcome(c)
		elif cmd == 'USER' and params:
			c.user = params[0][:10]
			if c.nick:
				self.welcome(c)
		elif cmd == 'PING':
			c.send(f':{SERVER} PONG {SERVER} :{params[0] if params else ""}')
		elif not c.nick or not c.user:
			c.send(f':{SERVER} 451 * :You have not registered')
		elif cmd == 'JOIN' and params:
			for chan in params[0].split(','):
				if chan[:1] != '#':
					c.send(f':{SERVER} 403 {nick} {chan} :No such channel')
					continue
				c.chans.add(chan.lower())
				self.deliver(chan, f':{nick}!{c.user}@{SERVER} JOIN {chan}')
				self.send_names(c, chan)
				if chan.lower() in self.topics:
					c.send(f':{SERVER} 332 {nick} {chan} :{self.topics[chan.lower()]}')
				self.mesh_send(f':{nick} JOIN {chan}')
		elif cmd == 'PART' and params:
			for chan in params[0].split(','):
				self.deliver(chan, f':{nick}!{c.user}@{SERVER} PART {chan}')
				c.chans.discard(chan.lower())
				self.mesh_send(f':{nick} PART {chan}')
		elif cmd in ('PRIVMSG', 'NOTICE') and len(params) >= 2:
			target, text = params[0], params[1]
			self.deliver(target, f':{nick}!{c.user}@{SERVER} {cmd} {target} :{text}', skip=c)
			if target[:1] == '#' or not any(cl.nick and cl.nick.lower() == target.lower() for cl in self.clients):
				self.mesh_send(f':{nick} {cmd} {target} :{text}')   # a DM between two clients here stays here
		elif cmd == 'TOPIC' and params:
			if len(params) > 1:
				self.topics[params[0].lower()] = params[1]
				self.deliver(params[0], f':{nick}!{c.user}@{SERVER} TOPIC {params[0]} :{params[1]}')
				self.mesh_send(f':{nick} TOPIC {params[0]} :{params[1]}')
			else:
				c.send(f':{SERVER} 332 {nick} {params[0]} :{self.topics.get(params[0].lower(), "")}')
		elif cmd == 'NAMES' and params:
			self.send_names(c, params[0])
		elif cmd == 'WHO' and params:
			for who in self.channel_names(params[0]):
				node = self.ids.get(who.lower(), 'local')
				c.send(f':{SERVER} 352 {nick} {params[0]} {node} {SERVER} {SERVER} {who} H :0 {who}')
			c.send(f':{SERVER} 315 {nick} {params[0]} :End of WHO list')
		elif cmd == 'WHOIS' and params:
			who  = params[-1]
			node = self.ids.get(who.lower())
			if node:
				c.send(f':{SERVER} 311 {nick} {who} {node} {SERVER} * :mesh node {node}')
			c.send(f':{SERVER} 318 {nick} {who} :End of WHOIS list')
		elif cmd == 'LIST':
			for chan in sorted(set(self.members) | {ch for cl in self.clients for ch in cl.chans}):
				c.send(f':{SERVER} 322 {nick} {chan} {len(self.channel_names(chan))} :{self.topics.get(chan, "")}')
			c.send(f':{SERVER} 323 {nick} :End of LIST')
		elif cmd == 'MODE' and params:
			if params[0][:1] == '#':
				c.send(f':{SERVER} 324 {nick} {params[0]} +nt')
			else:
				c.send(f':{SERVER} 221 {nick} +i')
		elif cmd == 'QUIT':
			c.writer.close()
		else:
			c.send(f':{SERVER} 421 {nick} {cmd} :Unknown command')

	def on_dm_fail(self, sender: str, target: str):
		'''Tell an IRC client its DM could not go out: the mesh user's key never arrived.

		:param sender: nick that sent the DM
		:param target: nick it was for
		'''

		for c in self.clients:
			if c.nick and c.nick.lower() == sender.lower():
				c.send(f':{SERVER} 401 {c.nick} {target} :No such mesh user (or their key has not arrived): message not sent')

	def on_local_line(self, node_id: str, line: str):
		'''Handle a line the gateway itself sent (web UI, gateway node): IRC clients see it unless it came from one of them.

		:param node_id: 16 hex digit id of the gateway node
		:param line: IRC line ":nick COMMAND params :text"
		'''

		nick = line[1:].split(' ', 1)[0].split('!')[0] if line.startswith(':') else ''
		if any(c.nick and c.nick.lower() == nick.lower() for c in self.clients):
			return   # an IRC client said it: deliver() already showed it to the others
		self.on_mesh_line(node_id, line)

	def on_mesh_line(self, node_id: str, line: str):
		'''Handle an IRC line heard on the mesh.

		:param node_id: 16 hex digit id of the node that sent it
		:param line: IRC line ":nick COMMAND params :text"
		'''

		if not line.startswith(':') or ' ' not in line:
			return
		prefix, _, rest = line[1:].partition(' ')
		nick   = self.display_nick(prefix.split('!')[0], node_id)
		full   = f'{nick}!{node_id}@{SERVER}'
		head, _, text = rest.partition(' :')
		parts  = head.split()
		if not parts:
			return
		cmd, args = parts[0].upper(), parts[1:]
		now    = time.time()

		if cmd in ('PRIVMSG', 'NOTICE') and args:
			if args[0][:1] == '#':
				self.members.setdefault(args[0].lower(), {})[nick] = now
			self.deliver(args[0], f':{full} {cmd} {args[0]} :{text}')
		elif cmd == 'JOIN' and args:
			fresh = nick not in self.members.setdefault(args[0].lower(), {})
			self.members[args[0].lower()][nick] = now
			if fresh:
				self.deliver(args[0], f':{full} JOIN {args[0]}')
		elif cmd == 'PART' and args:
			if self.members.get(args[0].lower(), {}).pop(nick, None):
				self.deliver(args[0], f':{full} PART {args[0]}')
		elif cmd == 'QUIT':
			for chan, members in self.members.items():
				if members.pop(nick, None):
					self.deliver(chan, f':{full} QUIT :{text}')
		elif cmd == 'NICK' and args:
			for chan, members in self.members.items():
				if members.pop(nick, None):
					members[args[0]] = now
					self.deliver(chan, f':{full} NICK :{args[0]}')
			self.ids[args[0].lower()] = node_id
		elif cmd == 'TOPIC' and args:
			self.topics[args[0].lower()] = text
			self.deliver(args[0], f':{full} TOPIC {args[0]} :{text}')

	def on_presence(self, node_id: str, nick: str, chans: list):
		'''A node announced itself (signed presence): it is in exactly these channels.

		:param node_id: 16 hex digit node id
		:param nick: its nick
		:param chans: channels it has joined
		'''

		nick   = self.display_nick(nick, node_id)
		full   = f'{nick}!{node_id}@{SERVER}'
		now    = time.time()
		wanted = {ch.lower() for ch in chans if ch[:1] == '#'}
		for chan in wanted:
			members = self.members.setdefault(chan, {})
			if now - members.get(nick, 0) >= NAMES_TTL:
				self.deliver(chan, f':{full} JOIN {chan}')
			members[nick] = now
		for chan, members in self.members.items():
			if chan not in wanted and members.pop(nick, None):
				self.deliver(chan, f':{full} PART {chan}')

	def send_names(self, c: Client, chan: str):
		'''Send the NAMES reply for a channel.

		:param c: the client
		:param chan: channel name
		'''

		c.send(f':{SERVER} 353 {c.nick} = {chan} :{" ".join(self.channel_names(chan))}')
		c.send(f':{SERVER} 366 {c.nick} {chan} :End of NAMES list')

	def welcome(self, c: Client):
		'''Registration replies.

		:param c: the client
		'''

		c.send(f':{SERVER} 001 {c.nick} :Welcome to Zero Relay Chat, {c.nick}')
		c.send(f':{SERVER} 002 {c.nick} :Your host is {SERVER}, bridged to the ZRC mesh')
		c.send(f':{SERVER} 003 {c.nick} :This server has no internet behind it')
		c.send(f':{SERVER} 004 {c.nick} {SERVER} zrc i nt')
		c.send(f':{SERVER} 375 {c.nick} :- {SERVER} Message of the day -')
		c.send(f':{SERVER} 372 {c.nick} :- #local reaches the nodes around you (4 hops), #wide and any other channel go mesh-wide')
		c.send(f':{SERVER} 376 {c.nick} :End of MOTD')
