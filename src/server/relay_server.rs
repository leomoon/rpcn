//! Authenticated, room-scoped UDP forwarding. No socket I/O under state locks.
use super::{
	Server,
	client::TerminateWatch,
	relay_hub::Datagram,
	relay_manager::{Allocation, Id, Member, RelayManager, random},
};
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
use parking_lot::RwLock;
use std::{
	collections::HashMap,
	net::SocketAddr,
	sync::Arc,
	time::{Duration, Instant},
};
use tokio::net::UdpSocket;
const HEADER: usize = 58;
pub const MAX_PACKET: usize = 1200;
#[derive(Default)]
struct Window {
	highest: u64,
	bits: u128,
}
impl Window {
	fn accept(&mut self, n: u64) -> bool {
		if self.bits == 0 {
			self.highest = n;
			self.bits = 1;
			return true;
		}
		if n > self.highest {
			let delta = n - self.highest;
			self.bits = if delta >= 128 { 1 } else { self.bits << delta | 1 };
			self.highest = n;
			true
		} else {
			let d = self.highest - n;
			if d >= 128 || self.bits & (1 << d) != 0 {
				false
			} else {
				self.bits |= 1 << d;
				true
			}
		}
	}
}
#[derive(Clone)]
pub struct Frame {
	pub kind: u8,
	pub seq: u64,
	pub member: Member,
	pub payload: Vec<u8>,
	pub route_generation: u64,
}
pub fn seal(a: &Allocation, up: bool, frame: &Frame) -> Option<Vec<u8>> {
	let mut plaintext = Vec::new();
	if frame.kind == 3 {
		plaintext.extend(frame.route_generation.to_le_bytes());
	}
	plaintext.extend(&frame.payload);
	if !(1..=8).contains(&frame.kind) || plaintext.len() > MAX_PACKET - HEADER - 16 {
		return None;
	}
	let mut b = b"RLY1".to_vec();
	b.push(1);
	b.push(frame.kind);
	b.extend((plaintext.len() as u16).to_le_bytes());
	b.extend(a.id);
	b.extend(a.epoch);
	b.extend(frame.seq.to_le_bytes());
	frame.member.encode(&mut b);
	let key = if up { &a.upstream } else { &a.downstream };
	let prefix = if up { a.up_prefix } else { a.down_prefix };
	let mut nonce = prefix.to_vec();
	nonce.extend(frame.seq.to_le_bytes());
	let mut tag = [0; 16];
	let encrypted = encrypt_aead(Cipher::chacha20_poly1305(), key, Some(&nonce), &b, &plaintext, &mut tag).ok()?;
	b.extend(encrypted);
	b.extend(tag);
	Some(b)
}
pub fn open(a: &Allocation, up: bool, b: &[u8]) -> Option<Frame> {
	if b.len() < HEADER + 16 || b.len() > MAX_PACKET || &b[..4] != b"RLY1" || b[4] != 1 || !(1..=8).contains(&b[5]) || b[8..24] != a.id || b[24..40] != a.epoch {
		return None;
	}
	let len = u16::from_le_bytes(b[6..8].try_into().ok()?) as usize;
	if len + HEADER + 16 != b.len() {
		return None;
	}
	let seq = u64::from_le_bytes(b[40..48].try_into().ok()?);
	let member = Member {
		id: u16::from_le_bytes(b[48..50].try_into().ok()?),
		generation: u64::from_le_bytes(b[50..58].try_into().ok()?),
	};
	let mut nonce = if up { a.up_prefix.to_vec() } else { a.down_prefix.to_vec() };
	nonce.extend(seq.to_le_bytes());
	let key = if up { &a.upstream } else { &a.downstream };
	let mut payload = decrypt_aead(Cipher::chacha20_poly1305(), key, Some(&nonce), &b[..HEADER], &b[HEADER..HEADER + len], &b[HEADER + len..]).ok()?;
	let route_generation = if b[5] == 3 {
		if payload.len() < 8 {
			return None;
		}
		let generation = u64::from_le_bytes(payload[..8].try_into().ok()?);
		payload.drain(..8);
		generation
	} else {
		0
	};
	Some(Frame {
		kind: b[5],
		seq,
		member,
		payload,
		route_generation,
	})
}
struct Binding {
	window: Window,
	seq: u64,
	endpoint: Option<SocketAddr>,
	pending: Option<(SocketAddr, [u8; 16], Instant)>,
	challenge_at: Option<Instant>,
}
impl Default for Binding {
	fn default() -> Self {
		Self {
			window: Window::default(),
			seq: 0,
			endpoint: None,
			pending: None,
			challenge_at: None,
		}
	}
}
impl Binding {
	fn encode_data(&mut self, a: &Allocation, member: Member, payload: Vec<u8>, route_generation: u64) -> Option<Vec<u8>> {
		let seq = self.seq;
		self.seq = self.seq.checked_add(1)?;
		seal(
			a,
			false,
			&Frame {
				kind: 3,
				seq,
				member,
				payload,
				route_generation,
			},
		)
	}
	fn encode(&mut self, a: &Allocation, kind: u8, member: Member, payload: Vec<u8>) -> Option<Vec<u8>> {
		let seq = self.seq;
		self.seq = self.seq.checked_add(1)?;
		seal(
			a,
			false,
			&Frame {
				kind,
				seq,
				member,
				payload,
				route_generation: 1,
			},
		)
	}
}
struct Budget {
	start: Instant,
	bytes: usize,
	packets: usize,
}
impl Budget {
	fn new() -> Self {
		Self {
			start: Instant::now(),
			bytes: 0,
			packets: 0,
		}
	}
	fn take(&mut self, bytes: usize, limit: usize, packets: usize) -> bool {
		if self.start.elapsed() >= Duration::from_secs(1) {
			self.start = Instant::now();
			self.bytes = 0;
			self.packets = 0
		}
		if self.bytes + bytes > limit || self.packets >= packets {
			return false;
		}
		self.bytes += bytes;
		self.packets += 1;
		true
	}
}
#[derive(Default)]
struct UdpState {
	bindings: HashMap<Id, Binding>,
	received: u64,
	forwarded: u64,
	rejected: u64,
}
impl UdpState {
	fn process(&mut self, manager: &mut RelayManager, b: &[u8], source: SocketAddr) -> Option<(SocketAddr, Vec<u8>)> {
		self.received += 1;
		let id: Id = b.get(8..24)?.try_into().ok()?;
		let a = manager.allocations.get(&id)?.clone();
		if a.expires <= Instant::now() {
			return None;
		}
		if !manager.hub.allow(&a, b.len()) {
			return None;
		}
		let frame = open(&a, true, b)?;
		let binding = self.bindings.entry(id).or_default();
		if !binding.window.accept(frame.seq) {
			return None;
		}
		let zero = Member { id: 0, generation: 0 };
		if frame.kind == 1 && frame.member == zero && frame.payload.len() == 16 {
			if binding.challenge_at.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
				return None;
			}
			let challenge = random();
			binding.pending = Some((source, challenge, Instant::now()));
			binding.challenge_at = Some(Instant::now());
			return binding.encode(&a, 6, zero, challenge.to_vec()).map(|b| (source, b));
		}
		if frame.kind == 7 && frame.member == zero {
			if let Some((address, challenge, at)) = binding.pending {
				if address == source && at.elapsed() < Duration::from_secs(5) && frame.payload == challenge {
					binding.endpoint = Some(source);
					binding.pending = None;
					if let Some(saved) = manager.allocations.get_mut(&id) {
						saved.bound = true;
						saved.binding_generation = saved.binding_generation.checked_add(1)?;
					}
					manager.hub.ws.remove(&id);
					manager.notify_ready(id);
					return binding.encode(&a, 2, zero, challenge.to_vec()).map(|b| (source, b));
				}
			}
			return None;
		}
		if binding.endpoint != Some(source) || manager.hub.ws.contains_key(&id) {
			return None;
		}
		if frame.kind == 4 && frame.member == zero && frame.payload.len() <= 16 {
			return binding.encode(&a, 5, zero, frame.payload).map(|b| (source, b));
		}
		if frame.kind == 8 && frame.member == zero {
			binding.endpoint = None;
			if let Some(saved) = manager.allocations.get_mut(&id) {
				saved.bound = false;
			}
			return None;
		}
		if frame.kind != 3 {
			return None;
		}
		let destination = manager.destination(&a, frame.member)?;
		if !manager.relay_data_allowed(a.id, destination.id, frame.route_generation, &frame.payload) {
			return None;
		}
		if manager.hub.ws.contains_key(&destination.id) {
			let current = manager.allocations.get(&id)?.clone();
			if manager.enqueue_ws({
				let mut d = Datagram::new(&current, &destination, frame.payload);
				d.route_generation = frame.route_generation;
				d
			}) {
				self.forwarded += 1;
			}
			return None;
		}
		let target = self.bindings.get_mut(&destination.id)?;
		let endpoint = target.endpoint?;
		let bytes = target.encode_data(&destination, a.member, frame.payload, frame.route_generation)?;
		self.forwarded += 1;
		Some((endpoint, bytes))
	}
	fn cleanup(&mut self, m: &RelayManager) {
		self.bindings.retain(|id, _| m.allocations.contains_key(id));
	}
}
// Aggregate only local durations and counts, never identities, payloads or keys.
#[derive(Default)]
pub(super) struct Metrics {
	pub(super) count: u64,
	pub(super) total_us: u64,
	pub(super) maximum_us: u64,
	pub(super) oversized: u64,
	pub(super) budget: u64,
	pub(super) no_output: u64,
	pub(super) send_errors: u64,
}
impl Metrics {
	pub(super) fn observe(&mut self, elapsed: Duration) {
		let us = elapsed.as_micros().min(u64::MAX as u128) as u64;
		self.count = self.count.saturating_add(1);
		self.total_us = self.total_us.saturating_add(us);
		self.maximum_us = self.maximum_us.max(us);
	}
	pub(super) fn report(&mut self, transport: &str) {
		tracing::info!(
			transport,
			count = self.count,
			mean_us = self.total_us.checked_div(self.count).unwrap_or(0),
			maximum_us = self.maximum_us,
			oversized = self.oversized,
			budget_denied = self.budget,
			no_output = self.no_output,
			send_errors = self.send_errors,
			"relay metrics (no_output includes handled controls and rejected packets)"
		);
		*self = Self::default();
	}
}

pub async fn serve(socket: UdpSocket, relay: Arc<RwLock<RelayManager>>, shutdown: tokio::sync::watch::Receiver<bool>) {
	serve_with_metrics(socket, relay, shutdown, false).await;
}
async fn serve_with_metrics(socket: UdpSocket, relay: Arc<RwLock<RelayManager>>, mut shutdown: tokio::sync::watch::Receiver<bool>, metrics_enabled: bool) {
	let mut metrics = Metrics::default();
	let mut reported = Instant::now();
	let (tx, mut incoming) = tokio::sync::mpsc::channel::<Datagram>(256);
	relay.write().hub.udp = Some(tx);
	let mut buffer = [0; MAX_PACKET + 1];
	let mut state = UdpState::default();
	let mut global = Budget::new();
	let mut interval = tokio::time::interval(Duration::from_secs(1));
	loop {
		tokio::select! {
		 item = incoming.recv() => {
			if let Some(d) = item {
				let outgoing = { let m = relay.read();
					if d.valid(&m) && !m.hub.ws.contains_key(&d.target) {
						state.bindings.get_mut(&d.target).and_then(|binding| {
							let endpoint = binding.endpoint?;
							binding.encode_data(m.allocations.get(&d.target)?, d.sender, d.payload,d.route_generation).map(|b| (endpoint,b))
						})
					} else { None }
				};
				if let Some((address,bytes)) = outgoing { let _ = socket.send_to(&bytes,address).await; }
			}
		 },
		 result=socket.recv_from(&mut buffer)=>{
			let Ok((len,source))=result else{break};
			if len>MAX_PACKET { if metrics_enabled { metrics.oversized+=1; } continue; }
			if !global.take(len,8*1024*1024,8192) { if metrics_enabled { metrics.budget+=1; } continue; }
			let begin=metrics_enabled.then(Instant::now);
			let outgoing={let mut manager=relay.write();state.process(&mut manager,&buffer[..len],source)};
			if let Some((address,bytes))=outgoing {
				let sent=socket.send_to(&bytes,address).await;
				if metrics_enabled && sent.is_err() { metrics.send_errors+=1; }
			} else { state.rejected+=1; if metrics_enabled { metrics.no_output+=1; } }
			if let Some(begin)=begin { metrics.observe(begin.elapsed()); }
		 },
		 _=interval.tick()=>{
			{let manager=relay.read();state.cleanup(&manager);}
			if metrics_enabled && reported.elapsed()>=Duration::from_secs(5) {metrics.report("udp-receive-to-forward");reported=Instant::now();}
		 },
		 _=shutdown.changed()=>break
		}
	}
	tracing::info!(received = state.received, forwarded = state.forwarded, rejected = state.rejected, "relay UDP stopped");
}
impl Server {
	pub async fn start_relay_udp(&self, shutdown: TerminateWatch) -> std::io::Result<()> {
		let bind = self.config.read().relay.udp_bind;
		if let Some(bind) = bind {
			let socket = UdpSocket::bind(bind).await?;
			tracing::info!(address=%socket.local_addr()?,"Relay UDP listener ready");
			let metrics_enabled = self.config.read().relay.metrics;
			tokio::spawn(serve_with_metrics(socket, self.relay.clone(), shutdown.recv, metrics_enabled));
		}
		Ok(())
	}
}
#[cfg(test)]
mod metric_tests {
	use super::*;
	#[test]
	fn aggregate_durations_remain_bounded_and_reset() {
		let mut metrics = Metrics::default();
		metrics.observe(Duration::from_micros(10));
		metrics.observe(Duration::from_micros(30));
		assert_eq!((metrics.count, metrics.total_us, metrics.maximum_us), (2, 40, 30));
		metrics.report("test");
		assert_eq!((metrics.count, metrics.total_us, metrics.maximum_us), (0, 0, 0));
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	fn allocation(m: &mut RelayManager, user: i64, room: u64) -> Allocation {
		m.allocate(user, user as u64, *b"NPUB30154_00", room, Member { id: user as u16, generation: 1 }).unwrap()
	}
	#[test]
	fn replay_and_authentication() {
		let mut m = RelayManager::default();
		let a = allocation(&mut m, 1, 1);
		let f = Frame {
			route_generation: 1,
			kind: 3,
			seq: 9,
			member: Member { id: 2, generation: 1 },
			payload: vec![7; 100],
		};
		let bytes = seal(&a, true, &f).unwrap();
		assert_eq!(open(&a, true, &bytes).unwrap().payload, f.payload);
		assert!(open(&a, false, &bytes).is_none());
		for n in 0..bytes.len() {
			let mut forged = bytes.clone();
			forged[n] ^= 1;
			assert!(open(&a, true, &forged).is_none());
		}
		let mut w = Window::default();
		assert!(w.accept(9));
		assert!(w.accept(7));
		assert!(!w.accept(7));
		assert!(w.accept(200));
		assert!(!w.accept(9));
	}
	#[test]
	fn rebinding_requires_challenge_and_budgets_are_bounded() {
		let mut m = RelayManager::default();
		let a = allocation(&mut m, 1, 1);
		let zero = Member { id: 0, generation: 0 };
		let old = "127.0.0.1:1000".parse().unwrap();
		let new = "127.0.0.1:2000".parse().unwrap();
		let mut state = UdpState::default();
		let bytes = seal(
			&a,
			true,
			&Frame {
				route_generation: 1,
				kind: 1,
				seq: 0,
				member: zero,
				payload: vec![0; 16],
			},
		)
		.unwrap();
		let (dest, challenge) = state.process(&mut m, &bytes, old).unwrap();
		assert_eq!(dest, old);
		assert_eq!(challenge.len(), bytes.len());
		assert!(state.bindings[&a.id].endpoint.is_none());
		let token = open(&a, false, &challenge).unwrap().payload;
		assert!(
			state
				.process(
					&mut m,
					&seal(
						&a,
						true,
						&Frame {
							route_generation: 1,
							kind: 7,
							seq: 1,
							member: zero,
							payload: token.clone()
						}
					)
					.unwrap(),
					new
				)
				.is_none()
		);
		assert!(state.bindings[&a.id].endpoint.is_none());
		assert!(
			state
				.process(
					&mut m,
					&seal(
						&a,
						true,
						&Frame {
							route_generation: 1,
							kind: 7,
							seq: 2,
							member: zero,
							payload: token
						}
					)
					.unwrap(),
					old
				)
				.is_some()
		);
		assert_eq!(state.bindings[&a.id].endpoint, Some(old));
		state.bindings.get_mut(&a.id).unwrap().challenge_at = None;
		let challenge = state
			.process(
				&mut m,
				&seal(
					&a,
					true,
					&Frame {
						route_generation: 1,
						kind: 1,
						seq: 3,
						member: zero,
						payload: vec![0; 16],
					},
				)
				.unwrap(),
				new,
			)
			.unwrap()
			.1;
		assert_eq!(state.bindings[&a.id].endpoint, Some(old));
		let token = open(&a, false, &challenge).unwrap().payload;
		assert!(
			state
				.process(
					&mut m,
					&seal(
						&a,
						true,
						&Frame {
							route_generation: 1,
							kind: 7,
							seq: 4,
							member: zero,
							payload: token
						}
					)
					.unwrap(),
					new
				)
				.is_some()
		);
		assert_eq!(state.bindings[&a.id].endpoint, Some(new));
		let mut budget = Budget::new();
		assert!(budget.take(10, 10, 1));
		assert!(!budget.take(1, 10, 1));
		m.revoke_login(1);
		state.cleanup(&m);
		assert!(state.bindings.is_empty());
	}
	#[tokio::test]
	async fn four_peers_real_socket() {
		let mut manager = RelayManager::default();
		let allocations: Vec<_> = (1..=4).map(|u| allocation(&mut manager, u, 1)).collect();
		let outside = allocation(&mut manager, 5, 2);
		let manager = Arc::new(RwLock::new(manager));
		let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let address = server.local_addr().unwrap();
		let (send, recv) = tokio::sync::watch::channel(false);
		let task = tokio::spawn(serve(server, manager.clone(), recv));
		let mut peers = Vec::new();
		for a in &allocations {
			let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
			s.connect(address).await.unwrap();
			let zero = Member { id: 0, generation: 0 };
			s.send(
				&seal(
					a,
					true,
					&Frame {
						route_generation: 1,
						kind: 1,
						seq: 0,
						member: zero,
						payload: vec![0; 16],
					},
				)
				.unwrap(),
			)
			.await
			.unwrap();
			let mut b = [0; 1200];
			let len = tokio::time::timeout(Duration::from_secs(1), s.recv(&mut b)).await.unwrap().unwrap();
			let challenge = open(a, false, &b[..len]).unwrap();
			assert_eq!(challenge.kind, 6);
			s.send(
				&seal(
					a,
					true,
					&Frame {
						route_generation: 1,
						kind: 7,
						seq: 1,
						member: zero,
						payload: challenge.payload,
					},
				)
				.unwrap(),
			)
			.await
			.unwrap();
			let len = tokio::time::timeout(Duration::from_secs(1), s.recv(&mut b)).await.unwrap().unwrap();
			assert_eq!(open(a, false, &b[..len]).unwrap().kind, 2);
			peers.push(s);
		}
		for i in 0..4 {
			for j in 0..4 {
				if i == j {
					continue;
				}
				let f = Frame {
					route_generation: 1,
					kind: 3,
					seq: 10 + j as u64,
					member: allocations[j].member,
					payload: vec![i as u8, j as u8],
				};
				peers[i].send(&seal(&allocations[i], true, &f).unwrap()).await.unwrap();
				let mut b = [0; 1200];
				let n = tokio::time::timeout(Duration::from_secs(1), peers[j].recv(&mut b)).await.unwrap().unwrap();
				let got = open(&allocations[j], false, &b[..n]).unwrap();
				assert_eq!(got.member, allocations[i].member);
				assert_eq!(got.payload, f.payload);
			}
		}
		let f = Frame {
			route_generation: 1,
			kind: 3,
			seq: 50,
			member: outside.member,
			payload: vec![1],
		};
		peers[0].send(&seal(&allocations[0], true, &f).unwrap()).await.unwrap();
		let mut b = [0; 1200];
		assert!(tokio::time::timeout(Duration::from_millis(40), peers[1].recv(&mut b)).await.is_err());
		manager.write().revoke_member(&allocations[1].title, 1, 2);
		let f = Frame {
			route_generation: 1,
			kind: 3,
			seq: 51,
			member: allocations[1].member,
			payload: vec![1],
		};
		peers[0].send(&seal(&allocations[0], true, &f).unwrap()).await.unwrap();
		assert!(tokio::time::timeout(Duration::from_millis(40), peers[1].recv(&mut b)).await.is_err());
		let _ = send.send(true);
		task.await.unwrap();
	}
}

#[cfg(test)]
mod cpp_interop {
	use super::super::relay_manager::RelayConfig;
	use super::*;
	#[tokio::test]
	#[ignore = "requires RPCN_CPP_RELAY_RUNNER compiled from the player repository"]
	async fn native_cpp_binding() {
		let runner = std::env::var("RPCN_CPP_RELAY_RUNNER").expect("native C++ relay fixture path");
		let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let addr = socket.local_addr().unwrap();
		let mut manager = RelayManager::default();
		let a = manager.allocate(1, 1, *b"NPUB30154_00", 1, Member { id: 16, generation: 7 }).unwrap();
		let config = RelayConfig {
			udp_bind: Some(addr),
			udp_host: "127.0.0.1".to_string(),
			udp_port: addr.port(),
			..Default::default()
		};
		let mut bytes = vec![0];
		bytes.extend(a.reply(&config));
		let file = std::env::temp_dir().join(format!("rpcn-cpp-{}.bin", u64::from_le_bytes(random())));
		std::fs::write(&file, bytes).unwrap();
		let (send, recv) = tokio::sync::watch::channel(false);
		let task = tokio::spawn(serve(socket, Arc::new(RwLock::new(manager)), recv));
		let result = tokio::time::timeout(Duration::from_secs(12), tokio::process::Command::new(runner).arg(&file).output())
			.await
			.unwrap()
			.unwrap();
		std::fs::remove_file(file).unwrap();
		let _ = send.send(true);
		task.await.unwrap();
		assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
	}
}
