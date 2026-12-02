//! Loopback WebSocket backend. nginx owns public TLS; RPCN owns authorization.
use super::{
	Server,
	client::TerminateWatch,
	relay_hub::{Datagram, MAX_GUEST, MAX_UDP_GUEST, WsBinding},
	relay_manager::{Allocation, Id, Member, RelayConfig, RelayManager},
};
use futures_util::{SinkExt, StreamExt};
use parking_lot::RwLock;
use std::{
	sync::Arc,
	time::{Duration, Instant},
};
use tokio::{
	net::{TcpListener, TcpStream},
	sync::{Semaphore, mpsc},
	time::timeout,
};
use tokio_tungstenite::{
	accept_hdr_async_with_config,
	tungstenite::{
		Message,
		handshake::server::{ErrorResponse, Request, Response},
		protocol::WebSocketConfig,
	},
};
const PROTOCOL: &str = "rpcn-relay.v1";
const AUTH_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_MESSAGE: usize = 36 + MAX_GUEST;

fn encode(d: &Datagram) -> Vec<u8> {
	let mut b = b"RLD1".to_vec();
	d.sender.encode(&mut b);
	d.recipient.encode(&mut b);
	b.extend(d.route_generation.to_le_bytes());
	b.extend((d.payload.len() as u32).to_le_bytes());
	b.extend(&d.payload);
	b
}
fn decode(b: &[u8]) -> Option<(Member, Member, u64, &[u8])> {
	if b.len() < 36 || b.len() > MAX_MESSAGE || &b[..4] != b"RLD1" {
		return None;
	}
	let member = |offset| {
		Some(Member {
			id: u16::from_le_bytes(b.get(offset..offset + 2)?.try_into().ok()?),
			generation: u64::from_le_bytes(b.get(offset + 2..offset + 10)?.try_into().ok()?),
		})
	};
	if u32::from_le_bytes(b[32..36].try_into().ok()?) as usize != b.len() - 36 {
		return None;
	}
	let sender = member(4)?;
	let target = member(14)?;
	if sender.id == 0 || sender.generation == 0 || target.id == 0 || target.generation == 0 {
		return None;
	}
	Some((sender, target, u64::from_le_bytes(b[24..32].try_into().ok()?), &b[36..]))
}
impl RelayManager {
	fn authenticate_ws(&mut self, bytes: &[u8], audience: &str, tx: mpsc::Sender<Datagram>) -> Option<Allocation> {
		if bytes.len() != 38 || &bytes[..4] != b"RLA1" || bytes[4..6] != 32u16.to_le_bytes() {
			return None;
		}
		self.expire();
		let now = Instant::now();
		let a = self
			.allocations
			.values_mut()
			.find(|a| a.ticket.len() == 32 && a.ticket_expires > now && a.ticket_audience == audience && openssl::memcmp::eq(&a.ticket, &bytes[6..]))?;
		a.ticket.clear(); // Consume under the same lock that installs the binding.
		a.binding_generation = a.binding_generation.checked_add(1)?;
		a.bound = true;
		let a = a.clone();
		self.hub.ws.insert(
			a.id,
			WsBinding {
				generation: a.binding_generation,
				sender: tx,
				full_since: None,
			},
		);
		self.notify_ready(a.id);
		Some(a)
	}
	fn ws_current(&self, id: Id, generation: u64) -> bool {
		self.allocations.get(&id).is_some_and(|a| a.bound && a.expires > Instant::now() && a.binding_generation == generation) && self.hub.ws.get(&id).is_some_and(|b| b.generation == generation)
	}
	fn ws_data(&mut self, id: Id, generation: u64, bytes: &[u8]) -> bool {
		if !self.ws_current(id, generation) {
			return false;
		}
		let Some((sender, target, generation, payload)) = decode(bytes) else {
			return false;
		};
		let a = self.allocations[&id].clone();
		if sender != a.member {
			return false;
		}
		if !self.hub.allow(&a, bytes.len()) {
			return true;
		} // Drop over-budget data without blocking.
		let Some(b) = self.destination(&a, target) else {
			return true;
		};
		let mut d = Datagram::new(&a, &b, payload.to_vec());
		d.route_generation = generation;
		if !d.valid(self) {
			return true;
		}
		if self.hub.ws.contains_key(&b.id) {
			self.enqueue_ws(d);
		} else if payload.len() <= MAX_UDP_GUEST {
			if let Some(tx) = &self.hub.udp {
				let _ = tx.try_send(d);
			}
		} else {
			return false;
		}
		true
	}
}
async fn connection(stream: TcpStream, config: RelayConfig, relay: Arc<RwLock<RelayManager>>, mut shutdown: tokio::sync::watch::Receiver<bool>, unauth: tokio::sync::OwnedSemaphorePermit) {
	let callback = |req: &Request, mut response: Response| -> Result<Response, ErrorResponse> {
		let protocol = req
			.headers()
			.get("Sec-WebSocket-Protocol")
			.and_then(|x| x.to_str().ok())
			.is_some_and(|x| x.split(',').any(|p| p.trim() == PROTOCOL));
		if req.uri().to_string() != config.ws_path || !protocol {
			return Err(Response::builder().status(400).body(Some("Invalid relay upgrade".into())).unwrap());
		}
		response.headers_mut().insert("Sec-WebSocket-Protocol", PROTOCOL.parse().unwrap());
		Ok(response)
	};
	let limits = WebSocketConfig::default()
		.read_buffer_size(4096)
		.write_buffer_size(0)
		.max_write_buffer_size(2 * MAX_MESSAGE)
		.max_message_size(Some(MAX_MESSAGE))
		.max_frame_size(Some(MAX_MESSAGE));
	let handshake = async {
		let mut ws = accept_hdr_async_with_config(stream, callback, Some(limits)).await.ok()?;
		let Message::Binary(bytes) = ws.next().await?.ok()? else { return None };
		let (tx, rx) = mpsc::channel(16);
		let a = relay.write().authenticate_ws(&bytes, &config.wss_url, tx)?;
		Some((ws, rx, a))
	};
	let Ok(Some((mut ws, mut incoming, a))) = timeout(AUTH_TIMEOUT, handshake).await else {
		return;
	};
	drop(unauth);
	let id = a.id;
	let generation = a.binding_generation;
	let session = async {
		timeout(WRITE_TIMEOUT, ws.send(Message::Binary(b"RLA1\0".to_vec().into()))).await.ok()?.ok()?;
		let mut tick = tokio::time::interval(Duration::from_secs(1));
		let mut last_ping = Instant::now();
		let mut metrics = super::relay_server::Metrics::default();
		let mut metrics_at = Instant::now();
		let mut pending: Option<(Vec<u8>, Instant)> = None;
		loop {
			tokio::select! {
				_ = shutdown.changed() => break,
				_ = tick.tick() => {
					if config.metrics && metrics_at.elapsed()>=Duration::from_secs(5) {metrics.report("wss-queue-to-send");metrics_at=Instant::now();}
					if !relay.read().ws_current(id,generation) || pending.as_ref().is_some_and(|(_,at)| at.elapsed() >= Duration::from_secs(15)) { break; }
					if pending.is_none() && last_ping.elapsed() >= Duration::from_secs(5) {
						let nonce = super::relay_manager::random::<8>().to_vec();
						timeout(WRITE_TIMEOUT, ws.send(Message::Ping(nonce.clone().into()))).await.ok()?.ok()?;
						pending = Some((nonce,Instant::now())); last_ping = Instant::now();
					}
				},
				item = incoming.recv() => {
					let Some(d) = item else { break };
					if !d.valid(&relay.read()) { continue; }
					let queued_at=d.created;
					timeout(WRITE_TIMEOUT, ws.send(Message::Binary(encode(&d).into()))).await.ok()?.ok()?;
					if config.metrics {metrics.observe(queued_at.elapsed());}
				},
				item = ws.next() => {
					match item {
						Some(Ok(Message::Binary(b))) => if !relay.write().ws_data(id,generation,&b) { break; },
						Some(Ok(Message::Pong(b))) => if pending.as_ref().is_some_and(|(nonce,_)| nonce.as_slice() == b.as_ref()) { pending = None; },
						Some(Ok(Message::Ping(_))) => { timeout(WRITE_TIMEOUT, ws.flush()).await.ok()?.ok()?; },
						_ => break,
					}
				}
			}
		}
		Some(())
	};
	session.await;
	relay.write().unbind_ws(id, generation);
	let _ = timeout(Duration::from_millis(100), ws.close(None)).await;
}
pub async fn serve(listener: TcpListener, config: RelayConfig, relay: Arc<RwLock<RelayManager>>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
	let connections = Arc::new(Semaphore::new(128));
	let unauthenticated = Arc::new(Semaphore::new(32));
	loop {
		tokio::select! {
			_ = shutdown.changed() => break,
			result = listener.accept() => {
				let Ok((stream,_)) = result else { break };
				let (Ok(total), Ok(unauth)) = (connections.clone().try_acquire_owned(), unauthenticated.clone().try_acquire_owned()) else { continue };
				let _ = stream.set_nodelay(true);
				let config = config.clone(); let relay = relay.clone(); let shutdown = shutdown.clone();
				tokio::spawn(async move { let _permit = total; connection(stream,config,relay,shutdown,unauth).await; });
			}
		}
	}
}
impl Server {
	pub async fn start_relay_ws(&self, shutdown: TerminateWatch) -> std::io::Result<()> {
		let config = self.config.read().relay.clone();
		if let Some(bind) = config.ws_bind {
			let listener = TcpListener::bind(bind).await?;
			tracing::info!(address=%listener.local_addr()?, "Relay WebSocket backend ready");
			tokio::spawn(serve(listener, config, self.relay.clone(), shutdown.recv));
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use tokio_tungstenite::{
		client_async,
		tungstenite::{
			client::IntoClientRequest,
			protocol::frame::{
				Frame,
				coding::{Data, OpCode},
			},
		},
	};
	type ClientWs = tokio_tungstenite::WebSocketStream<TcpStream>;
	fn configuration() -> RelayConfig {
		RelayConfig {
			ws_bind: Some("127.0.0.1:0".parse().unwrap()),
			ws_path: "/custom-relay".into(),
			wss_url: "wss://relay.example/custom-relay".into(),
			..Default::default()
		}
	}
	fn allocate(m: &mut RelayManager, user: i64, room: u64) -> Allocation {
		let a = m
			.allocate(
				user,
				user as u64,
				*b"NPUB30154_00",
				room,
				Member {
					id: user as u16,
					generation: user as u64,
				},
			)
			.unwrap();
		let a = m.allocations.get_mut(&a.id).unwrap();
		a.issue_ticket(&configuration());
		a.clone()
	}
	fn auth(a: &Allocation) -> Vec<u8> {
		let mut b = b"RLA1".to_vec();
		b.extend(32u16.to_le_bytes());
		b.extend(&a.ticket);
		b
	}
	async fn client(address: std::net::SocketAddr, path: &str, protocol: &str) -> Result<ClientWs, tokio_tungstenite::tungstenite::Error> {
		let mut request = format!("ws://{address}{path}").into_client_request()?;
		request.headers_mut().insert("Sec-WebSocket-Protocol", protocol.parse().unwrap());
		let stream = TcpStream::connect(address).await.unwrap();
		timeout(Duration::from_secs(2), client_async(request, stream)).await.unwrap().map(|(ws, response)| {
			assert_eq!(response.headers()["Sec-WebSocket-Protocol"], PROTOCOL);
			ws
		})
	}
	async fn login(address: std::net::SocketAddr, a: &Allocation) -> ClientWs {
		let mut ws = client(address, "/custom-relay", PROTOCOL).await.unwrap();
		ws.send(Message::Binary(auth(a).into())).await.unwrap();
		assert_eq!(next(&mut ws).await, Message::Binary(b"RLA1\0".to_vec().into()));
		ws
	}
	async fn next(ws: &mut ClientWs) -> Message {
		timeout(Duration::from_secs(2), ws.next()).await.unwrap().unwrap().unwrap()
	}
	async fn fixture(m: RelayManager) -> (std::net::SocketAddr, Arc<RwLock<RelayManager>>, tokio::sync::watch::Sender<bool>, tokio::task::JoinHandle<()>) {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = listener.local_addr().unwrap();
		let m = Arc::new(RwLock::new(m));
		let (tx, rx) = tokio::sync::watch::channel(false);
		let task = tokio::spawn(serve(listener, configuration(), m.clone(), rx));
		(address, m, tx, task)
	}
	#[test]
	fn tickets_are_single_use_expiring_and_audience_bound() {
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let bytes = auth(&a);
		let (tx, _) = mpsc::channel(1);
		assert!(m.authenticate_ws(&bytes, "wss://wrong.example/custom-relay", tx.clone()).is_none());
		m.allocations.get_mut(&a.id).unwrap().ticket_expires = Instant::now();
		assert!(m.authenticate_ws(&bytes, &configuration().wss_url, tx.clone()).is_none());
		m.allocations.get_mut(&a.id).unwrap().issue_ticket(&configuration());
		assert!(m.authenticate_ws(&bytes, &configuration().wss_url, tx.clone()).is_none());
		let fresh = auth(&m.allocations[&a.id]);
		let bound = m.authenticate_ws(&fresh, &configuration().wss_url, tx.clone()).unwrap();
		assert!(m.authenticate_ws(&fresh, &configuration().wss_url, tx.clone()).is_none());
		m.allocations.get_mut(&a.id).unwrap().issue_ticket(&configuration());
		let fresh = auth(&m.allocations[&a.id]);
		let newer = m.authenticate_ws(&fresh, &configuration().wss_url, tx.clone()).unwrap();
		m.unbind_ws(a.id, bound.binding_generation);
		assert!(m.ws_current(a.id, newer.binding_generation));
		m.revoke_login(a.login);
		assert!(m.authenticate_ws(&fresh, &configuration().wss_url, tx).is_none());
		assert!(m.hub.ws.is_empty());
	}
	#[tokio::test]
	async fn upgrade_denials_and_text_are_closed() {
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let (address, m, stop, task) = fixture(m).await;
		assert!(client(address, "/wrong", PROTOCOL).await.is_err());
		assert!(client(address, "/custom-relay", "wrong").await.is_err());
		let mut ws = client(address, "/custom-relay", PROTOCOL).await.unwrap();
		ws.send(Message::Binary(vec![0; 38].into())).await.unwrap();
		assert!(!matches!(timeout(Duration::from_secs(2), ws.next()).await.unwrap(), Some(Ok(Message::Binary(_)))));
		let mut ws = login(address, &a).await;
		ws.send(Message::Text("not gameplay".into())).await.unwrap();
		assert!(matches!(next(&mut ws).await, Message::Close(_)));
		assert!(!m.read().allocations[&a.id].bound);
		stop.send(true).unwrap();
		task.await.unwrap();
	}
	#[tokio::test]
	async fn real_ws_delivery_fragmentation_and_sender_validation() {
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let b = allocate(&mut m, 2, 1);
		let outside = allocate(&mut m, 3, 2);
		let (address, m, stop, task) = fixture(m).await;
		let mut wa = login(address, &a).await;
		let mut wb = login(address, &b).await;
		let payload = vec![7; 4096];
		let mut d = Datagram::new(&a, &b, payload.clone());
		let bytes = encode(&d);
		wa.send(Message::Frame(Frame::message(bytes[..100].to_vec(), OpCode::Data(Data::Binary), false))).await.unwrap();
		wa.send(Message::Frame(Frame::message(bytes[100..].to_vec(), OpCode::Data(Data::Continue), true))).await.unwrap();
		let Message::Binary(received) = next(&mut wb).await else { panic!("binary expected") };
		let (sender, target, _, p) = decode(&received).unwrap();
		assert_eq!(sender, a.member);
		assert_eq!(target, b.member);
		assert_eq!(p, payload);
		// Empty datagrams retain their boundary and identities.
		d.payload.clear();
		wa.send(Message::Binary(encode(&d).into())).await.unwrap();
		assert_eq!(decode(next(&mut wb).await.into_data().as_ref()).unwrap().3.len(), 0);
		let cross = Datagram::new(&a, &outside, vec![1]);
		wa.send(Message::Binary(encode(&cross).into())).await.unwrap();
		assert!(timeout(Duration::from_millis(40), wb.next()).await.is_err());
		d.sender = b.member;
		wa.send(Message::Binary(encode(&d).into())).await.unwrap();
		assert!(matches!(next(&mut wa).await, Message::Close(_)));
		assert!(!m.read().allocations[&a.id].bound);
		drop(wb);
		stop.send(true).unwrap();
		task.await.unwrap();
	}
	#[tokio::test]
	async fn real_udp_to_ws_and_ws_to_udp() {
		use super::super::relay_server::{Frame as UdpFrame, open, seal};
		use tokio::net::UdpSocket;
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let b = allocate(&mut m, 2, 1);
		let (address, m, stop, task) = fixture(m).await;
		let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		let udp_addr = server.local_addr().unwrap();
		let udp_task = tokio::spawn(super::super::relay_server::serve(server, m.clone(), stop.subscribe()));
		let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
		udp.connect(udp_addr).await.unwrap();
		let zero = Member { id: 0, generation: 0 };
		let mut buffer = [0; 1200];
		udp.send(
			&seal(
				&a,
				true,
				&UdpFrame {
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
		let n = timeout(Duration::from_secs(2), udp.recv(&mut buffer)).await.unwrap().unwrap();
		let token = open(&a, false, &buffer[..n]).unwrap().payload;
		udp.send(
			&seal(
				&a,
				true,
				&UdpFrame {
					route_generation: 1,
					kind: 7,
					seq: 1,
					member: zero,
					payload: token,
				},
			)
			.unwrap(),
		)
		.await
		.unwrap();
		let n = timeout(Duration::from_secs(2), udp.recv(&mut buffer)).await.unwrap().unwrap();
		assert_eq!(open(&a, false, &buffer[..n]).unwrap().kind, 2);
		let mut ws = login(address, &b).await;
		udp.send(
			&seal(
				&a,
				true,
				&UdpFrame {
					route_generation: 1,
					kind: 3,
					seq: 2,
					member: b.member,
					payload: vec![1, 2, 3],
				},
			)
			.unwrap(),
		)
		.await
		.unwrap();
		let Message::Binary(bytes) = next(&mut ws).await else { panic!("binary expected") };
		let (sender, target, _, payload) = decode(&bytes).unwrap();
		assert_eq!(sender, a.member);
		assert_eq!(target, b.member);
		assert_eq!(payload, [1, 2, 3]);
		ws.send(Message::Binary(encode(&Datagram::new(&b, &a, vec![4, 5, 6])).into())).await.unwrap();
		let n = timeout(Duration::from_secs(2), udp.recv(&mut buffer)).await.unwrap().unwrap();
		let got = open(&a, false, &buffer[..n]).unwrap();
		assert_eq!(got.member, b.member);
		assert_eq!(got.payload, [4, 5, 6]);
		// A WebSocket takes ownership of A's upstream. Late UDP cannot enter that session.
		let mut wa = login(address, &a).await;
		udp.send(
			&seal(
				&a,
				true,
				&UdpFrame {
					route_generation: 1,
					kind: 3,
					seq: 3,
					member: b.member,
					payload: vec![9],
				},
			)
			.unwrap(),
		)
		.await
		.unwrap();
		assert!(timeout(Duration::from_millis(40), ws.next()).await.is_err());
		wa.send(Message::Binary(encode(&Datagram::new(&a, &b, vec![7])).into())).await.unwrap();
		assert_eq!(decode(next(&mut ws).await.into_data().as_ref()).unwrap().3, [7]);
		m.write().revoke_member(&a.title, a.room, a.user);
		assert!(matches!(next(&mut wa).await, Message::Close(_)));
		stop.send(true).unwrap();
		task.await.unwrap();
		udp_task.await.unwrap();
	}
	#[test]
	fn stale_and_full_queues_do_not_hold_the_manager() {
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let b = allocate(&mut m, 2, 1);
		for item in [&a, &b] {
			let (tx, _) = mpsc::channel(1);
			m.authenticate_ws(&auth(item), &configuration().wss_url, tx).unwrap();
		}
		let (tx, mut rx) = mpsc::channel(1);
		m.hub.ws.get_mut(&b.id).unwrap().sender = tx;
		let d = Datagram::new(&m.allocations[&a.id], &m.allocations[&b.id], vec![1]);
		assert!(m.enqueue_ws(d.clone()));
		assert!(!m.enqueue_ws(d.clone()));
		m.hub.ws.get_mut(&b.id).unwrap().full_since = Some(Instant::now() - Duration::from_secs(2));
		assert!(!m.enqueue_ws(d.clone()));
		assert!(!m.allocations[&b.id].bound);
		assert!(!rx.try_recv().unwrap().valid(&m));
		let mut aged = d;
		aged.created = Instant::now() - Duration::from_secs(2);
		assert!(!aged.valid(&m));
		assert!(m.allocate(4, 4, *b"NPUB30154_00", 1, Member { id: 4, generation: 4 }).is_ok());
	}
	#[tokio::test]
	async fn malformed_lengths_oversize_and_abrupt_close() {
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let (address, m, stop, task) = fixture(m).await;
		let mut ws = login(address, &a).await;
		ws.send(Message::Binary(vec![0; MAX_MESSAGE + 1].into())).await.unwrap();
		let result = timeout(Duration::from_secs(2), ws.next()).await.unwrap();
		assert!(!matches!(result, Some(Ok(Message::Binary(_)))));
		let a = {
			let mut m = m.write();
			let a = m.allocations.get_mut(&a.id).unwrap();
			a.issue_ticket(&configuration());
			a.clone()
		};
		let ws = login(address, &a).await;
		drop(ws);
		timeout(Duration::from_secs(2), async {
			loop {
				if !m.read().allocations[&a.id].bound {
					break;
				}
				tokio::task::yield_now().await;
			}
		})
		.await
		.unwrap();
		let mut bad = vec![0; 36];
		bad[..4].copy_from_slice(b"RLD1");
		assert!(decode(&bad).is_none());
		stop.send(true).unwrap();
		task.await.unwrap();
	}
	#[tokio::test]
	async fn library_handles_partial_writes_and_bounds_stalled_writes() {
		use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};
		// A 17-byte pipe forces a large binary message through many partial writes.
		let (left, right) = tokio::io::duplex(17);
		let mut writer = WebSocketStream::from_raw_socket(left, Role::Server, None).await;
		let mut reader = WebSocketStream::from_raw_socket(right, Role::Client, None).await;
		let bytes = vec![42; MAX_MESSAGE];
		let send = writer.send(Message::Binary(bytes.clone().into()));
		let receive = reader.next();
		let (sent, received) = timeout(Duration::from_secs(2), async { tokio::join!(send, receive) }).await.unwrap();
		sent.unwrap();
		assert_eq!(received.unwrap().unwrap().into_data().as_ref(), bytes);
		let (left, _unread) = tokio::io::duplex(17);
		let mut writer = WebSocketStream::from_raw_socket(left, Role::Server, None).await;
		assert!(timeout(WRITE_TIMEOUT, writer.send(Message::Binary(vec![0; MAX_MESSAGE].into()))).await.is_err());
	}
	#[tokio::test]
	async fn partial_http_request_expires_without_blocking_other_clients() {
		use tokio::io::{AsyncReadExt, AsyncWriteExt};
		let mut m = RelayManager::default();
		let a = allocate(&mut m, 1, 1);
		let (address, _, stop, task) = fixture(m).await;
		let mut slow = TcpStream::connect(address).await.unwrap();
		slow.write_all(b"GET /custom").await.unwrap();
		let mut ws = login(address, &a).await;
		ws.close(None).await.unwrap();
		let mut byte = [0];
		assert_eq!(timeout(Duration::from_secs(6), slow.read(&mut byte)).await.unwrap().unwrap(), 0);
		stop.send(true).unwrap();
		task.await.unwrap();
	}
	#[tokio::test]
	#[ignore = "requires RPCN_CPP_WSS_RUNNER compiled from the player repository"]
	async fn native_cpp_wss_through_tls_proxy() {
		use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};
		let runner = std::env::var("RPCN_CPP_WSS_RUNNER").expect("native WSS runner");
		let root = std::env::temp_dir().join(format!("rpcn-wss-{}", u64::from_le_bytes(super::super::relay_manager::random())));
		std::fs::create_dir(&root).unwrap();
		let cert = root.join("cert.pem");
		let key = root.join("key.pem");
		let result = tokio::process::Command::new("openssl")
			.args([
				"req",
				"-x509",
				"-newkey",
				"rsa:2048",
				"-nodes",
				"-subj",
				"/CN=localhost",
				"-addext",
				"subjectAltName=DNS:localhost",
				"-days",
				"1",
				"-keyout",
			])
			.arg(&key)
			.arg("-out")
			.arg(&cert)
			.output()
			.await
			.unwrap();
		assert!(result.status.success());
		let certificate = std::fs::read(&cert).unwrap();
		let private_key = std::fs::read(&key).unwrap();
		let chain = rustls_pemfile::certs(&mut certificate.as_slice()).collect::<Result<Vec<_>, _>>().unwrap();
		let key = rustls_pemfile::private_key(&mut private_key.as_slice()).unwrap().unwrap();
		let acceptor = TlsAcceptor::from(Arc::new(ServerConfig::builder().with_no_client_auth().with_single_cert(chain, key).unwrap()));
		let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let backend_address = backend.local_addr().unwrap();
		let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let address = proxy.local_addr().unwrap();
		let mut config = configuration();
		config.wss_url = format!("wss://localhost:{}/custom-relay", address.port());
		let mut manager = RelayManager::default();
		let a = allocate(&mut manager, 1, 1);
		let b = allocate(&mut manager, 2, 1);
		for id in [a.id, b.id] {
			manager.allocations.get_mut(&id).unwrap().issue_ticket(&config);
		}
		let a = manager.allocations[&a.id].clone();
		let b = manager.allocations[&b.id].clone();
		let mut reply = vec![0];
		reply.extend(a.reply(&config));
		let input = root.join("allocation.bin");
		std::fs::write(&input, reply).unwrap();
		let manager = Arc::new(RwLock::new(manager));
		let (stop, shutdown) = tokio::sync::watch::channel(false);
		let backend_task = tokio::spawn(serve(backend, config, manager.clone(), shutdown));
		let proxy_task = tokio::spawn(async move {
			let (stream, _) = proxy.accept().await.unwrap();
			let mut tls = acceptor.accept(stream).await.unwrap();
			let mut target = TcpStream::connect(backend_address).await.unwrap();
			let _ = tokio::io::copy_bidirectional(&mut tls, &mut target).await;
		});
		let mut peer = login(backend_address, &b).await;
		let child = tokio::process::Command::new(runner).arg(&input).arg(&cert).kill_on_drop(true).output();
		let echo = async {
			for size in [0, 4096, 65507] {
				let Message::Binary(bytes) = next(&mut peer).await else { panic!("binary") };
				let (sender, target, _, payload) = decode(&bytes).unwrap();
				assert_eq!(sender, a.member);
				assert_eq!(target, b.member);
				assert_eq!(payload.len(), size);
				peer.send(Message::Binary(encode(&Datagram::new(&b, &a, payload.to_vec())).into())).await.unwrap();
			}
		};
		let (result, ()) = timeout(Duration::from_secs(10), async { tokio::join!(child, echo) }).await.unwrap();
		let result = result.unwrap();
		assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
		stop.send(true).unwrap();
		backend_task.await.unwrap();
		proxy_task.abort();
		std::fs::remove_dir_all(root).unwrap();
	}
}
