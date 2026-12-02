//! Room-scoped relay state. Lock ordering: room manager before relay manager.
use super::client::ComId;
use rand::{RngCore, rngs::OsRng};
use std::{
	collections::HashMap,
	net::SocketAddr,
	time::{Duration, Instant},
};

pub const ALPN: &[u8] = b"rpcn-relay/1";
pub const TICKET_LIFETIME: Duration = Duration::from_secs(30);
pub const LIFETIME: Duration = Duration::from_secs(60);
pub type Id = [u8; 16];
pub fn random<const N: usize>() -> [u8; N] {
	let mut b = [0; N];
	OsRng.fill_bytes(&mut b);
	b
}
#[derive(Clone, Default)]
pub struct RelayConfig {
	pub metrics: bool,
	pub udp_bind: Option<SocketAddr>,
	pub udp_host: String,
	pub udp_port: u16,
	pub ws_bind: Option<SocketAddr>,
	pub ws_path: String,
	pub wss_url: String,
}
impl RelayConfig {
	pub fn flags(&self) -> u16 {
		u16::from(self.udp_bind.is_some()) | (u16::from(self.ws_bind.is_some()) << 1)
	}
	pub fn parse(data: &HashMap<&str, &str>) -> Result<Self, std::io::Error> {
		let invalid = || std::io::Error::other("Invalid relay configuration");
		let bind = |key| -> Result<Option<SocketAddr>, std::io::Error> {
			match data.get(key) {
				None | Some(&"") => Ok(None),
				Some(v) => v.parse().map(Some).map_err(|_| invalid()),
			}
		};
		let c = Self {
			metrics: data.get("relay_metrics").unwrap_or(&"false").parse().map_err(|_| invalid())?,
			udp_bind: bind("relay_udp_bind")?,
			udp_host: data.get("relay_udp_public_host").unwrap_or(&"").to_string(),
			udp_port: data.get("relay_udp_public_port").unwrap_or(&"0").parse().map_err(|_| invalid())?,
			ws_bind: bind("relay_ws_bind")?,
			ws_path: data.get("relay_ws_path").unwrap_or(&"/rpcn-relay").to_string(),
			wss_url: data.get("relay_wss_public_url").unwrap_or(&"").to_string(),
		};
		if c.udp_bind.is_some()
			&& (c.udp_port == 0
				|| c.udp_host.is_empty()
				|| c.udp_host.len() > 253
				|| matches!(c.udp_host.as_str(), "0.0.0.0" | "::")
				|| !c.udp_host.bytes().all(|x| x.is_ascii_alphanumeric() || b".-:".contains(&x)))
		{
			return Err(invalid());
		}
		if let Some(bind) = c.ws_bind {
			if !bind.ip().is_loopback()
				|| !c.ws_path.starts_with('/')
				|| c.ws_path.len() > 2048
				|| c.wss_url.len() > 2048
				|| !c.wss_url.starts_with("wss://")
				|| c.wss_url.bytes().any(|x| x <= 32 || x >= 127 || b"@?#\\".contains(&x))
			{
				return Err(invalid());
			}
			let authority = c.wss_url[6..].split_once('/').ok_or_else(invalid)?;
			if authority.0.is_empty() || format!("/{}", authority.1) != c.ws_path {
				return Err(invalid());
			}
		}
		Ok(c)
	}
	pub fn endpoints(&self, out: &mut Vec<u8>) {
		out.extend(self.flags().to_le_bytes());
		string(out, if self.udp_bind.is_some() { &self.udp_host } else { "" });
		out.extend(if self.udp_bind.is_some() { self.udp_port } else { 0 }.to_le_bytes());
		string(out, if self.ws_bind.is_some() { &self.wss_url } else { "" });
	}
}
pub fn string(out: &mut Vec<u8>, s: &str) {
	out.extend((s.len() as u16).to_le_bytes());
	out.extend(s.as_bytes());
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Member {
	pub id: u16,
	pub generation: u64,
}
impl Member {
	pub fn encode(self, out: &mut Vec<u8>) {
		out.extend(self.id.to_le_bytes());
		out.extend(self.generation.to_le_bytes());
	}
}
#[derive(Clone)]
pub struct Allocation {
	pub id: Id,
	pub epoch: Id,
	pub user: i64,
	pub npid: String,
	pub bound: bool,
	pub binding_generation: u64,
	pub login: u64,
	pub title: ComId,
	pub room: u64,
	pub member: Member,
	pub expires: Instant,
	pub upstream: [u8; 32],
	pub downstream: [u8; 32],
	pub up_prefix: [u8; 4],
	pub down_prefix: [u8; 4],
	pub ticket: Vec<u8>,
	pub ticket_expires: Instant,
	pub ticket_audience: String,
}
impl Allocation {
	pub fn issue_ticket(&mut self, config: &RelayConfig) {
		self.ticket = if config.ws_bind.is_some() { random::<32>().to_vec() } else { Vec::new() };
		self.ticket_expires = Instant::now() + TICKET_LIFETIME;
		self.ticket_audience = config.wss_url.clone();
	}

	pub fn reply(&self, c: &RelayConfig) -> Vec<u8> {
		let mut b = Vec::new();
		b.extend(self.id);
		b.extend(self.epoch);
		b.extend(self.login.to_le_bytes());
		self.member.encode(&mut b);
		b.extend(60u32.to_le_bytes());
		b.extend(65507u32.to_le_bytes());
		b.extend(1200u16.to_le_bytes());
		b.extend(c.flags().to_le_bytes());
		c.endpoints(&mut b);
		b.extend(self.upstream);
		b.extend(self.downstream);
		b.extend(self.up_prefix);
		b.extend(self.down_prefix);
		b.extend((self.ticket.len() as u16).to_le_bytes());
		b.extend(&self.ticket);
		b
	}
}
#[derive(Default)]
pub struct RelayManager {
	pub allocations: HashMap<Id, Allocation>,
	pub channels: HashMap<u64, tokio::sync::mpsc::Sender<Vec<u8>>>,
	pub hub: super::relay_hub::Hub,
	pub pairs: HashMap<(Id, Id), super::relay_routes::PairRoute>,
}
impl RelayManager {
	fn remove_where(&mut self, reason: u8, predicate: impl Fn(&Allocation) -> bool) {
		let ids: Vec<_> = self.allocations.values().filter(|a| predicate(a)).map(|a| a.id).collect();
		for id in ids {
			if let Some(a) = self.allocations.remove(&id) {
				self.hub.ws.remove(&id);
				self.pairs.retain(|(a, b), _| *a != id && *b != id);
				for other in self.allocations.values().filter(|peer| peer.title == a.title && peer.room == a.room) {
					if let Some(channel) = self.channels.get(&other.login) {
						let mut body = Vec::new();
						body.extend(other.id);
						body.extend(other.epoch);
						a.member.encode(&mut body);
						let mut packet = vec![2];
						packet.extend(0x7003u16.to_le_bytes());
						packet.extend(57u32.to_le_bytes());
						packet.extend(0u64.to_le_bytes());
						packet.extend(body);
						let _ = channel.try_send(packet);
					}
				}
				if let Some(channel) = self.channels.get(&a.login) {
					let mut b = vec![2];
					b.extend(0x7002u16.to_le_bytes());
					b.extend(48u32.to_le_bytes());
					b.extend(0u64.to_le_bytes());
					b.extend(a.id);
					b.extend(a.epoch);
					b.push(reason);
					let _ = channel.try_send(b);
				}
			}
		}
		let active: std::collections::HashSet<_> = self.allocations.values().map(|a| a.login).collect();
		self.channels.retain(|login, _| active.contains(login));
	}
	pub fn release(&mut self, id: Id) {
		self.remove_where(1, |a| a.id == id);
	}
	pub fn expire(&mut self) {
		let now = Instant::now();
		self.remove_where(3, |a| a.expires <= now);
		self.hub.cleanup(&self.allocations);
	}
	pub fn allocate(&mut self, user: i64, login: u64, title: ComId, room: u64, member: Member) -> Result<Allocation, u8> {
		self.expire();
		if let Some(a) = self
			.allocations
			.values()
			.find(|a| a.user == user && a.login == login && a.title == title && a.room == room && a.member == member)
		{
			return Ok(a.clone());
		}
		if self.allocations.len() >= 4096 || self.allocations.values().filter(|a| a.user == user).count() >= 8 {
			return Err(5);
		}
		let a = Allocation {
			id: random(),
			epoch: random(),
			user,
			npid: String::new(),
			bound: false,
			binding_generation: 0,
			login,
			title,
			room,
			member,
			expires: Instant::now() + LIFETIME,
			upstream: random(),
			downstream: random(),
			up_prefix: random(),
			down_prefix: random(),
			ticket: Vec::new(),
			ticket_expires: Instant::now(),
			ticket_audience: String::new(),
		};
		self.allocations.insert(a.id, a.clone());
		Ok(a)
	}
	pub fn notify_ready(&self, id: Id) {
		let Some(a) = self.allocations.get(&id) else { return };
		for other in self
			.allocations
			.values()
			.filter(|other| other.id != a.id && other.title == a.title && other.room == a.room && other.expires > Instant::now())
		{
			for (own, peer) in [(a, other), (other, a)] {
				if let Some(channel) = self.channels.get(&own.login) {
					let mut body = Vec::new();
					body.extend(own.id);
					body.extend(own.epoch);
					peer.member.encode(&mut body);
					body.extend(1u64.to_le_bytes());
					string(&mut body, &peer.npid);
					let mut packet = vec![2];
					packet.extend(0x7000u16.to_le_bytes());
					packet.extend((15u32 + body.len() as u32).to_le_bytes());
					packet.extend(0u64.to_le_bytes());
					packet.extend(body);
					let _ = channel.try_send(packet);
				}
			}
		}
	}
	pub fn revoke_login(&mut self, login: u64) {
		self.remove_where(2, |a| a.login == login);
	}
	pub fn revoke_member(&mut self, title: &ComId, room: u64, user: i64) {
		self.remove_where(1, |a| a.title == *title && a.room == room && a.user == user);
	}
	pub fn revoke_room(&mut self, title: &ComId, room: u64) {
		self.remove_where(4, |a| a.title == *title && a.room == room);
	}
}
#[cfg(test)]
mod tests {
	use super::*;
	#[test]
	fn lifecycle() {
		let mut m = RelayManager::default();
		let title = *b"NPUB30154_00";
		let member = Member { id: 16, generation: 1 };
		let a = m.allocate(1, 2, title, 3, member).unwrap();
		assert_ne!(a.upstream, a.downstream);
		assert_eq!(m.allocate(1, 2, title, 3, member).unwrap().id, a.id);
		m.revoke_member(&title, 3, 1);
		assert!(m.allocations.is_empty());
		let b = m.allocate(1, 2, title, 3, Member { generation: 2, ..member }).unwrap();
		assert_ne!(a.id, b.id);
		m.revoke_login(2);
		assert!(m.allocations.is_empty());
	}
	#[test]
	fn expiry() {
		let mut m = RelayManager::default();
		let a = m.allocate(1, 2, *b"NPUB30154_00", 3, Member { id: 16, generation: 1 }).unwrap();
		m.allocations.get_mut(&a.id).unwrap().expires = Instant::now();
		m.expire();
		assert!(m.allocations.is_empty());
	}
	#[test]
	fn ready_and_departed_are_generation_scoped() {
		let mut m = RelayManager::default();
		let title = *b"NPUB30154_00";
		let a = m.allocate(1, 10, title, 1, Member { id: 16, generation: 100 }).unwrap();
		let b = m.allocate(2, 20, title, 1, Member { id: 32, generation: 200 }).unwrap();
		for (id, name) in [(a.id, "RelayA"), (b.id, "RelayB")] {
			let entry = m.allocations.get_mut(&id).unwrap();
			entry.npid = name.to_string();
			entry.bound = true;
		}
		let (tx_a, mut rx_a) = tokio::sync::mpsc::channel(8);
		let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(8);
		m.channels.insert(10, tx_a);
		m.channels.insert(20, tx_b);
		m.notify_ready(a.id);
		let notice = rx_a.try_recv().unwrap();
		assert_eq!(u16::from_le_bytes(notice[1..3].try_into().unwrap()), 0x7000);
		assert_eq!(&notice[15..31], &a.id);
		assert!(notice.ends_with(b"RelayB"));
		assert!(rx_b.try_recv().unwrap().ends_with(b"RelayA"));
		m.revoke_member(&title, 1, 1);
		let notice = rx_b.try_recv().unwrap();
		assert_eq!(notice.len(), 57);
		assert_eq!(&notice[15..31], &b.id);
		assert_eq!(u16::from_le_bytes(notice[1..3].try_into().unwrap()), 0x7003);
		assert_eq!(u64::from_le_bytes(notice[49..57].try_into().unwrap()), 100);
		assert_eq!(u16::from_le_bytes(rx_a.try_recv().unwrap()[1..3].try_into().unwrap()), 0x7002);
	}

	#[test]
	fn configuration() {
		assert_eq!(RelayConfig::parse(&HashMap::new()).unwrap().flags(), 0);
		assert!(!RelayConfig::parse(&HashMap::new()).unwrap().metrics);
		assert!(RelayConfig::parse(&HashMap::from([("relay_metrics", "true")])).unwrap().metrics);
		assert!(RelayConfig::parse(&HashMap::from([("relay_metrics", "invalid")])).is_err());
		let mut d = HashMap::from([("relay_udp_bind", "0.0.0.0:3659")]);
		assert!(RelayConfig::parse(&d).is_err());
		d.insert("relay_udp_public_host", "example.test");
		d.insert("relay_udp_public_port", "3659");
		assert_eq!(RelayConfig::parse(&d).unwrap().flags(), 1);
		d.insert("relay_ws_bind", "0.0.0.0:8080");
		assert!(RelayConfig::parse(&d).is_err());
	}
}
