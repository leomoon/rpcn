//! Room-scoped relay state. Lock ordering: room manager before relay manager.
use super::client::ComId;
use rand::{RngCore, rngs::OsRng};
use std::{
	collections::HashMap,
	net::SocketAddr,
	time::{Duration, Instant},
};

pub const ALPN: &[u8] = b"rpcn-relay/1";
pub const LIFETIME: Duration = Duration::from_secs(60);
pub type Id = [u8; 16];
pub fn random<const N: usize>() -> [u8; N] {
	let mut b = [0; N];
	OsRng.fill_bytes(&mut b);
	b
}
#[derive(Clone, Default)]
pub struct RelayConfig {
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
}
impl Allocation {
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
}
impl RelayManager {
	fn remove_where(&mut self, reason: u8, predicate: impl Fn(&Allocation) -> bool) {
		let ids: Vec<_> = self.allocations.values().filter(|a| predicate(a)).map(|a| a.id).collect();
		for id in ids {
			if let Some(a) = self.allocations.remove(&id) {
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
	pub fn expire(&mut self) {
		let now = Instant::now();
		self.remove_where(3, |a| a.expires <= now);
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
			login,
			title,
			room,
			member,
			expires: Instant::now() + LIFETIME,
			upstream: random(),
			downstream: random(),
			up_prefix: random(),
			down_prefix: random(),
			ticket: random::<32>().to_vec(),
		};
		self.allocations.insert(a.id, a.clone());
		Ok(a)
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
	fn configuration() {
		assert_eq!(RelayConfig::parse(&HashMap::new()).unwrap().flags(), 0);
		let mut d = HashMap::from([("relay_udp_bind", "0.0.0.0:3659")]);
		assert!(RelayConfig::parse(&d).is_err());
		d.insert("relay_udp_public_host", "example.test");
		d.insert("relay_udp_public_port", "3659");
		assert_eq!(RelayConfig::parse(&d).unwrap().flags(), 1);
		d.insert("relay_ws_bind", "0.0.0.0:8080");
		assert!(RelayConfig::parse(&d).is_err());
	}
}
